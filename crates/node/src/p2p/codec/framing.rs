use super::{FRAME_LENGTH_BYTES, invalid_data};
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::io;

pub(super) const FRAME_READ_CHUNK_BYTES: usize = 16 * 1024;

pub(in crate::p2p) async fn read_frame<T>(io: &mut T, maximum: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let length = read_frame_length(io, maximum).await?;
    let mut frame = Vec::with_capacity(initial_frame_capacity(length));
    read_frame_body(io, &mut frame, length).await?;
    Ok(frame)
}

pub(super) async fn read_tagged_frame<T>(
    io: &mut T,
    maximum: usize,
    limit_for: impl FnOnce(u8) -> Option<usize> + Send,
) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let length = read_frame_length(io, maximum).await?;
    if length == 0 {
        return Err(invalid_data("empty peer frame"));
    }
    let mut tag = [0_u8; 1];
    io.read_exact(&mut tag).await?;
    let limit = limit_for(tag[0])
        .ok_or_else(|| invalid_data("peer frame tag is invalid for this stream"))?;
    if length > limit {
        return Err(invalid_data("peer frame exceeds its message limit"));
    }
    let mut frame = Vec::with_capacity(initial_frame_capacity(length));
    frame.push(tag[0]);
    read_frame_body(io, &mut frame, length).await?;
    Ok(frame)
}

async fn read_frame_length<T>(io: &mut T, maximum: usize) -> io::Result<usize>
where
    T: AsyncRead + Unpin + Send,
{
    let mut length = [0_u8; FRAME_LENGTH_BYTES];
    io.read_exact(&mut length).await?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| invalid_data("peer frame length does not fit this platform"))?;
    if length > maximum {
        return Err(invalid_data("peer frame exceeds the protocol limit"));
    }
    Ok(length)
}

async fn read_frame_body<T>(io: &mut T, frame: &mut Vec<u8>, length: usize) -> io::Result<()>
where
    T: AsyncRead + Unpin + Send,
{
    let mut chunk = [0_u8; FRAME_READ_CHUNK_BYTES];
    while frame.len() < length {
        let needed = (length - frame.len()).min(chunk.len());
        let received = io.read(&mut chunk[..needed]).await?;
        if received == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer frame ended before its declared length",
            ));
        }
        frame.extend_from_slice(&chunk[..received]);
    }
    Ok(())
}

pub(super) const fn initial_frame_capacity(length: usize) -> usize {
    if length < FRAME_READ_CHUNK_BYTES {
        length
    } else {
        FRAME_READ_CHUNK_BYTES
    }
}

pub(in crate::p2p) async fn write_frame<T>(
    io: &mut T,
    frame: Vec<u8>,
    maximum: usize,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    if frame.len() > maximum {
        return Err(invalid_data(
            "outbound peer frame exceeds the protocol limit",
        ));
    }
    let length = u32::try_from(frame.len())
        .map_err(|_| invalid_data("outbound peer frame length does not fit the protocol"))?;
    io.write_all(&length.to_be_bytes()).await?;
    io.write_all(&frame).await
}
