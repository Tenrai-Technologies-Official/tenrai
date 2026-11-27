use std::process::Command;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct ProcessStats {
    pub(crate) rss_bytes: u64,
    pub(crate) peak_rss_bytes: u64,
    pub(crate) peak_commit_bytes: u64,
    pub(crate) cpu_millis: u64,
    pub(crate) handles: u64,
    pub(crate) read_bytes: u64,
    pub(crate) read_operations: u64,
    pub(crate) write_bytes: u64,
    pub(crate) write_operations: u64,
}

impl ProcessStats {
    pub(crate) fn since(self, earlier: Self) -> Self {
        Self {
            rss_bytes: self.rss_bytes.saturating_sub(earlier.rss_bytes),
            peak_rss_bytes: self.peak_rss_bytes,
            peak_commit_bytes: self.peak_commit_bytes,
            cpu_millis: self.cpu_millis.saturating_sub(earlier.cpu_millis),
            handles: self.handles.saturating_sub(earlier.handles),
            read_bytes: self.read_bytes.saturating_sub(earlier.read_bytes),
            read_operations: self.read_operations.saturating_sub(earlier.read_operations),
            write_bytes: self.write_bytes.saturating_sub(earlier.write_bytes),
            write_operations: self
                .write_operations
                .saturating_sub(earlier.write_operations),
        }
    }
}

/// Via the shell, so a measurement adds nothing to the dependency graph. The I/O counters are
/// file I/O of this process; `$PID` would be the shell's own.
pub(crate) fn sample() -> Option<ProcessStats> {
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter 'ProcessId = {}'; \
         '{{0}} {{1}} {{2}} {{3}} {{4}} {{5}} {{6}} {{7}} {{8}}' -f $p.WorkingSetSize, \
         [long](($p.KernelModeTime + $p.UserModeTime) / 10000), $p.HandleCount, \
         $p.ReadTransferCount, $p.ReadOperationCount, $p.WriteTransferCount, \
         $p.WriteOperationCount, ([long]$p.PeakWorkingSetSize * 1024), \
         ([long]$p.PeakPageFileUsage * 1024)",
        std::process::id()
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let mut fields = text.split_whitespace().map(str::parse::<u64>);
    let rss_bytes = fields.next()?.ok()?;
    let cpu_millis = fields.next()?.ok()?;
    let handles = fields.next()?.ok()?;
    let read_bytes = fields.next()?.ok()?;
    let read_operations = fields.next()?.ok()?;
    let write_bytes = fields.next()?.ok()?;
    let write_operations = fields.next()?.ok()?;
    Some(ProcessStats {
        rss_bytes,
        peak_rss_bytes: fields.next()?.ok()?,
        peak_commit_bytes: fields.next()?.ok()?,
        cpu_millis,
        handles,
        read_bytes,
        read_operations,
        write_bytes,
        write_operations,
    })
}

#[cfg(test)]
#[path = "process_stats_cases.rs"]
mod tests;
