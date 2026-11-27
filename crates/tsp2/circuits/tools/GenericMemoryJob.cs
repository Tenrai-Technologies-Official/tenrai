using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace Tenrai {
    public sealed class GenericMemoryJob : IDisposable {
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint STARTF_USESTDHANDLES = 0x00000100;
        private const uint GENERIC_READ = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint CREATE_ALWAYS = 2;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        private const uint JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100;
        private const uint JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        private const int JobObjectExtendedLimitInformation = 9;
        private const uint WAIT_OBJECT_0 = 0;
        private const uint WAIT_TIMEOUT = 258;
        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO {
            public int cb;
            public IntPtr lpReserved;
            public IntPtr lpDesktop;
            public IntPtr lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(
            IntPtr hJob,
            int jobObjectInfoClass,
            IntPtr lpJobObjectInfo,
            uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool QueryInformationJobObject(
            IntPtr hJob,
            int jobObjectInfoClass,
            out JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
            uint cbJobObjectInfoLength,
            IntPtr lpReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS counters);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private IntPtr job;
        private IntPtr process;
        private IntPtr thread;
        private IntPtr childLog;
        private IntPtr childInput;
        private bool disposed;

        public int ProcessId { get; private set; }

        private GenericMemoryJob() { }

        public static GenericMemoryJob Start(
                string commandLine,
                ulong memoryLimitBytes,
                string currentDirectory,
                string childLogPath) {
            if (memoryLimitBytes == 0) {
                throw new ArgumentOutOfRangeException("memoryLimitBytes");
            }
            var result = new GenericMemoryJob();
            try {
                result.job = CreateJobObjectW(IntPtr.Zero, null);
                if (result.job == IntPtr.Zero) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed");
                }

                var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                limits.BasicLimitInformation.LimitFlags =
                    JOB_OBJECT_LIMIT_PROCESS_MEMORY |
                    JOB_OBJECT_LIMIT_JOB_MEMORY |
                    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                limits.ProcessMemoryLimit = new UIntPtr(memoryLimitBytes);
                limits.JobMemoryLimit = new UIntPtr(memoryLimitBytes);
                int limitSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
                IntPtr limitBuffer = Marshal.AllocHGlobal(limitSize);
                try {
                    Marshal.StructureToPtr(limits, limitBuffer, false);
                    if (!SetInformationJobObject(result.job, JobObjectExtendedLimitInformation,
                            limitBuffer, (uint)limitSize)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject failed");
                    }
                } finally {
                    Marshal.FreeHGlobal(limitBuffer);
                }

                var startup = new STARTUPINFO();
                startup.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                var inheritable = new SECURITY_ATTRIBUTES();
                inheritable.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
                inheritable.bInheritHandle = true;
                result.childLog = CreateFileW(childLogPath, GENERIC_WRITE,
                    FILE_SHARE_READ, ref inheritable, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
                if (result.childLog == INVALID_HANDLE_VALUE) {
                    result.childLog = IntPtr.Zero;
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW for child log failed");
                }
                result.childInput = CreateFileW("NUL", GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, ref inheritable, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
                if (result.childInput == INVALID_HANDLE_VALUE) {
                    result.childInput = IntPtr.Zero;
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW for child stdin failed");
                }
                startup.dwFlags = unchecked((int)STARTF_USESTDHANDLES);
                startup.hStdInput = result.childInput;
                startup.hStdOutput = result.childLog;
                startup.hStdError = result.childLog;
                PROCESS_INFORMATION pi;
                var line = new StringBuilder(commandLine);
                if (!CreateProcessW(null, line, IntPtr.Zero, IntPtr.Zero, true, CREATE_SUSPENDED,
                        IntPtr.Zero, currentDirectory, ref startup, out pi)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW failed");
                }
                result.process = pi.hProcess;
                result.thread = pi.hThread;
                result.ProcessId = pi.dwProcessId;

                if (!AssignProcessToJobObject(result.job, result.process)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "AssignProcessToJobObject failed");
                }
                if (ResumeThread(result.thread) == UInt32.MaxValue) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread failed");
                }
                return result;
            } catch {
                if (result.process != IntPtr.Zero) {
                    TerminateProcess(result.process, 1);
                }
                result.Dispose();
                throw;
            }
        }

        public bool HasExited() {
            uint state = WaitForSingleObject(process, 0);
            if (state == WAIT_OBJECT_0) return true;
            if (state == WAIT_TIMEOUT) return false;
            throw new Win32Exception(Marshal.GetLastWin32Error(), "WaitForSingleObject failed");
        }

        public uint ExitCode() {
            uint result;
            if (!GetExitCodeProcess(process, out result)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess failed");
            }
            return result;
        }

        public void TerminateForTimeout(uint exitCode) {
            if (!TerminateJobObject(job, exitCode)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "TerminateJobObject failed");
            }
        }

        public ulong[] ProcessIoTotals() {
            IO_COUNTERS counters;
            if (!GetProcessIoCounters(process, out counters)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetProcessIoCounters failed");
            }
            return new ulong[] {
                counters.ReadTransferCount, counters.WriteTransferCount,
                counters.ReadOperationCount, counters.WriteOperationCount,
                counters.OtherTransferCount, counters.OtherOperationCount
            };
        }

        public ulong PeakProcessMemoryBytes() {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
            uint size = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            if (!QueryInformationJobObject(job, JobObjectExtendedLimitInformation,
                    out limits, size, IntPtr.Zero)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryInformationJobObject failed");
            }
            return limits.PeakProcessMemoryUsed.ToUInt64();
        }

        public ulong PeakJobMemoryBytes() {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
            uint size = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            if (!QueryInformationJobObject(job, JobObjectExtendedLimitInformation,
                    out limits, size, IntPtr.Zero)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryInformationJobObject failed");
            }
            return limits.PeakJobMemoryUsed.ToUInt64();
        }

        public void Dispose() {
            if (disposed) return;
            disposed = true;
            if (thread != IntPtr.Zero) {
                CloseHandle(thread);
                thread = IntPtr.Zero;
            }
            if (childInput != IntPtr.Zero) {
                CloseHandle(childInput);
                childInput = IntPtr.Zero;
            }
            if (childLog != IntPtr.Zero) {
                CloseHandle(childLog);
                childLog = IntPtr.Zero;
            }
            if (process != IntPtr.Zero) {
                CloseHandle(process);
                process = IntPtr.Zero;
            }
            // Closing the job also stops the child if the launcher aborts.
            if (job != IntPtr.Zero) {
                CloseHandle(job);
                job = IntPtr.Zero;
            }
        }
    }
}
