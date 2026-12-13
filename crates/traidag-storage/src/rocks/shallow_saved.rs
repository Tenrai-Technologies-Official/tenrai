//! The shallow part of the node cache kept in a file beside the store, so that a restart puts it
//! back with one sequential read instead of reading it again node by node.

use super::TraiDagStore;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tenrai_primitives::Hash384;
use tenrai_traidag::patricia::walk::nodes_below;
use tenrai_traidag::patricia::{KEY_BYTES, PatriciaConfig, node_depth, node_matches};

const MAGIC: &[u8; 16] = b"TRAI_SHALLOW_N_2";
/// Records are written and checked in chunks of about this size.
const CHUNK_BYTES: usize = 8 << 20;
/// Sync periodically to avoid a large flush during cut writes.
const SYNC_EVERY_CHUNKS: u32 = 8;
/// The fewest bytes a record takes: its id, its length and a branch or an extension's tag and depth.
const LEAST_RECORD_BYTES: usize = RECORD_HEAD + 3;
/// No branch or extension comes near this; a larger record means a damaged file.
const MAX_RECORD_BYTES: usize = 4096;
const ID_BYTES: usize = 48;
const RECORD_HEAD: usize = ID_BYTES + 2;
const CHUNK_HEAD: usize = 1 + 4 + 4 + 32;
/// What a node costs the shallow part at most, as the preload counts it.
const NODE_COST: usize = 320;
/// Room left for the nodes the cuts read meanwhile, as the preload leaves it.
const FILL_PERCENT: usize = 90;
/// A file older than this many cuts holds too many nodes the state replaced since: about six
/// hours of 2.5 s cuts.
pub const MAX_SAVED_AGE_CUTS: u64 = 8_640;

/// Counts and completion status for a shallow cache save or load.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SavedShallow {
    pub nodes: u64,
    pub bytes: u64,
    /// The whole file was read, or the whole cached part written.
    pub complete: bool,
}

struct PartialSave<'a>(Option<&'a Path>);

impl Drop for PartialSave<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn read_part(input: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    match input.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

impl TraiDagStore {
    /// Saves cached branches and extensions reachable from the finalized roots at `height`.
    pub fn save_shallow_trie(
        &self,
        roots: &[(PatriciaConfig, Hash384)],
        height: u64,
        path: &Path,
        stop: &AtomicBool,
    ) -> io::Result<SavedShallow> {
        let mut saved = SavedShallow::default();
        if stop.load(Ordering::Acquire) {
            return Ok(saved);
        }
        let depth = self.nodes().shallow_depth();
        // Keep the lock on a stable file across replacement of the cache.
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_added_extension("lock"))?;
        lock.try_lock()?;
        // Reuse the old .partial name after an interrupted save of shallow-nodes.bin.
        let partial = if path.extension().is_some_and(|ext| ext == "bin") {
            path.with_extension("partial")
        } else {
            path.with_added_extension("partial")
        };
        match fs::remove_file(&partial) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let file = File::create_new(&partial)?;
        let mut pending_save = PartialSave(Some(&partial));
        let mut out = BufWriter::with_capacity(1 << 20, file);
        out.write_all(MAGIC)?;
        out.write_all(&self.shallow_binding(depth, roots.len()))?;
        out.write_all(&height.to_be_bytes())?;
        let mut chunk = Chunk::default();
        let mut unsynced = 0_u32;
        for (map, (config, root)) in roots.iter().enumerate() {
            chunk.map = u8::try_from(map).unwrap_or(u8::MAX);
            let mut pending = vec![(([0; KEY_BYTES], 0_u16), *root)];
            while let Some((place, id)) = pending.pop() {
                if stop.load(Ordering::Acquire) {
                    return Ok(saved);
                }
                let Some(bytes) = self.nodes().peek(id) else {
                    continue;
                };
                let Some(split) = node_depth(&bytes).filter(|split| *split <= depth) else {
                    continue;
                };
                if bytes.len() <= MAX_RECORD_BYTES {
                    chunk.push(id, &bytes);
                    saved.nodes += 1;
                    saved.bytes += bytes.len() as u64;
                    if chunk.records.len() >= CHUNK_BYTES {
                        chunk.write(&mut out, &mut unsynced)?;
                    }
                }
                if split < depth {
                    pending.extend(
                        nodes_below(*config, id, &bytes, place)
                            .into_iter()
                            .filter(|((_, at), _)| *at <= depth),
                    );
                }
            }
            if chunk.count > 0 {
                chunk.write(&mut out, &mut unsynced)?;
            }
        }
        // A chunk of no records ends the file.
        chunk.write(&mut out, &mut unsynced)?;
        let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        if stop.load(Ordering::Acquire) {
            return Ok(saved);
        }
        fs::rename(&partial, path)?;
        pending_save.0 = None;
        if let Some(parent) = path.parent()
            && let Ok(directory) = File::open(parent)
        {
            let _ = directory.sync_all();
        }
        saved.complete = true;
        Ok(saved)
    }

    /// Loads a recent cache for this store, depth and map layout. Stops at the first invalid
    /// chunk after checking its digest and each node's content hash.
    pub fn load_shallow_trie(
        &self,
        configs: &[PatriciaConfig],
        height: u64,
        path: &Path,
        stop: &AtomicBool,
    ) -> io::Result<SavedShallow> {
        let depth = self.nodes().shallow_depth();
        let mut input = BufReader::with_capacity(1 << 20, File::open(path)?);
        let mut header = [0_u8; MAGIC.len() + BINDING_BYTES + 8];
        let mut loaded = SavedShallow::default();
        if !read_part(&mut input, &mut header)?
            || &header[..MAGIC.len()] != MAGIC
            || header[MAGIC.len()..MAGIC.len() + BINDING_BYTES]
                != self.shallow_binding(depth, configs.len())
        {
            return Ok(loaded);
        }
        let saved_at = u64::from_be_bytes(
            header[MAGIC.len() + BINDING_BYTES..]
                .try_into()
                .expect("eight bytes"),
        );
        if saved_at > height || height - saved_at > MAX_SAVED_AGE_CUTS {
            return Ok(loaded);
        }
        let mut chunk = Chunk::default();
        while !stop.load(Ordering::Acquire) {
            let Some(count) = chunk.read(&mut input)? else {
                return Ok(loaded);
            };
            if count == 0 {
                loaded.complete = input.fill_buf()?.is_empty();
                return Ok(loaded);
            }
            let Some(config) = configs.get(usize::from(chunk.map)) else {
                return Ok(loaded);
            };
            let Some(nodes) = chunk.nodes(*config, count, depth) else {
                return Ok(loaded);
            };
            if !self.nodes().shallow_room_for(
                nodes.iter().map(|(id, _)| id),
                NODE_COST,
                FILL_PERCENT,
            ) {
                return Ok(loaded);
            }
            loaded.nodes += nodes.len() as u64;
            loaded.bytes += nodes
                .iter()
                .map(|(_, bytes)| bytes.len() as u64)
                .sum::<u64>();
            self.nodes().put_shared(nodes);
        }
        Ok(loaded)
    }

    /// The store's identity, the shallow depth and the number of maps a file was written for.
    fn shallow_binding(&self, depth: u16, maps: usize) -> [u8; BINDING_BYTES] {
        let identity = self.identity();
        let mut binding = [0_u8; BINDING_BYTES];
        for (at, hash) in [
            identity.chain_id(),
            identity.genesis_hash(),
            identity.params_hash(),
        ]
        .iter()
        .enumerate()
        {
            binding[at * ID_BYTES..(at + 1) * ID_BYTES].copy_from_slice(hash.as_bytes());
        }
        binding[3 * ID_BYTES..3 * ID_BYTES + 2].copy_from_slice(&depth.to_be_bytes());
        binding[3 * ID_BYTES + 2] = u8::try_from(maps).unwrap_or(u8::MAX);
        binding
    }
}

const BINDING_BYTES: usize = 3 * ID_BYTES + 3;

/// The records of one map, with the map's place among the roots.
#[derive(Default)]
struct Chunk {
    map: u8,
    count: u32,
    records: Vec<u8>,
}

impl Chunk {
    fn push(&mut self, id: Hash384, bytes: &[u8]) {
        self.records.extend_from_slice(id.as_bytes());
        self.records
            .extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
        self.records.extend_from_slice(bytes);
        self.count += 1;
    }

    /// The map, count and length that go in front of the records, under the digest with them.
    fn head(&self) -> [u8; 9] {
        let mut head = [0_u8; 9];
        head[0] = self.map;
        head[1..5].copy_from_slice(&self.count.to_be_bytes());
        head[5..9].copy_from_slice(
            &u32::try_from(self.records.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        head
    }

    fn digest(head: &[u8], records: &[u8]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(head);
        hasher.update(records);
        hasher.finalize()
    }

    /// Writes the records with their head and digest in front, and empties the chunk. The final
    /// sync before the rename publishes the file; the ones between only spread its writing.
    fn write(&mut self, out: &mut BufWriter<File>, unsynced: &mut u32) -> io::Result<()> {
        let head = self.head();
        out.write_all(&head)?;
        out.write_all(Self::digest(&head, &self.records).as_bytes())?;
        out.write_all(&self.records)?;
        *unsynced += 1;
        if *unsynced >= SYNC_EVERY_CHUNKS {
            out.flush()?;
            out.get_ref().sync_data()?;
            *unsynced = 0;
        }
        self.records.clear();
        self.count = 0;
        Ok(())
    }

    /// Reads the next chunk and returns its record count; `None` for a file that ends early, a
    /// chunk larger than any written or one whose digest does not match.
    fn read(&mut self, input: &mut BufReader<File>) -> io::Result<Option<u32>> {
        let mut head = [0_u8; CHUNK_HEAD];
        if !read_part(input, &mut head)? {
            return Ok(None);
        }
        self.map = head[0];
        let count = u32::from_be_bytes(head[1..5].try_into().expect("four bytes"));
        let length = u32::from_be_bytes(head[5..9].try_into().expect("four bytes")) as usize;
        if (count == 0 && length != 0) || length > CHUNK_BYTES + RECORD_HEAD + MAX_RECORD_BYTES {
            return Ok(None);
        }
        self.records.resize(length, 0);
        if !read_part(input, &mut self.records)?
            || Self::digest(&head[..9], &self.records).as_bytes() != &head[9..]
        {
            return Ok(None);
        }
        Ok(Some(count))
    }

    /// The nodes of a checked chunk; `None` unless it holds exactly `count` branches and
    /// extensions within `depth`, each matching its hash for `config`.
    fn nodes(
        &self,
        config: PatriciaConfig,
        count: u32,
        depth: u16,
    ) -> Option<Vec<(Hash384, Arc<Vec<u8>>)>> {
        // The records bound how many the chunk can hold, before anything is allocated for them.
        let count = usize::try_from(count).ok()?;
        if count > self.records.len() / LEAST_RECORD_BYTES {
            return None;
        }
        let mut nodes = Vec::with_capacity(count);
        let mut rest = self.records.as_slice();
        for _ in 0..count {
            let (id, after) = rest.split_at_checked(ID_BYTES)?;
            let (length, after) = after.split_at_checked(2)?;
            let length = usize::from(u16::from_be_bytes(length.try_into().ok()?));
            let (bytes, after) = after.split_at_checked(length)?;
            let id = Hash384(id.try_into().ok()?);
            node_depth(bytes).filter(|split| *split <= depth)?;
            if !node_matches(config, id, bytes) {
                return None;
            }
            nodes.push((id, Arc::new(bytes.to_vec())));
            rest = after;
        }
        rest.is_empty().then_some(nodes)
    }
}

#[cfg(test)]
#[path = "tests/shallow_saved.rs"]
mod tests;
