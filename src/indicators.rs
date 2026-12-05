//! Heuristiques de triage — pas de verdict, juste des pistes à vérifier.
//! Jamais d’exécution du binaire.

/// APIs Windows souvent liées à injection, persistance, réseau, anti-debug.
pub const PE_SUSPICIOUS: &[&str] = &[
    "virtualalloc",
    "virtualprotect",
    "virtualallocex",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "ntcreatethreadex",
    "queueuserapc",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
    "setthreadcontext",
    "resumethread",
    "loadlibrary",
    "getprocaddress",
    "ldrloaddll",
    "winexec",
    "shellexecute",
    "createprocess",
    "system",
    "urldownloadtofile",
    "internetopen",
    "internetconnect",
    "httpopenrequest",
    "winhttpopen",
    "wsastartup",
    "connect",
    "send",
    "recv",
    "cryptencrypt",
    "cryptacquirecontext",
    "b64decode",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "outputdebugstring",
    "createtoolhelp32snapshot",
    "process32first",
    "setwindowshookex",
    "regsetvalue",
    "regcreatekey",
    "openprocess",
    "adjusttokenprivileges",
    "lookupprivilegevalue",
    "createfilemapping",
    "mapviewoffile",
    "gettemppath",
    "sleep",
];

/// Symboles / libc souvent liés à injection, debug, réseau, packing runtime.
pub const ELF_SUSPICIOUS: &[&str] = &[
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "memfd_create",
    "execve",
    "execveat",
    "dlopen",
    "dlsym",
    "mmap",
    "mprotect",
    "socket",
    "connect",
    "send",
    "recv",
    "prctl",
    "clone",
    "fork",
    "system",
    "popen",
    "setuid",
    "capset",
    "inotify_init",
    "openat",
];

const PACKER_SECTIONS: &[&str] = &[
    "upx", "themida", "vmp", "vmp0", "vmp1", "aspack", "asprotect", "mpress", "pec1", "pec2",
    "nsp0", "nsp1", "mew", ".ndata",
];

pub fn match_pe_import(dll: &str, name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let d = dll.to_ascii_lowercase();
    PE_SUSPICIOUS.iter().any(|api| n.contains(api))
        || d.contains("wininet")
        || d.contains("winhttp")
        || d.contains("ws2_32")
}

pub fn match_elf_symbol(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let n = n.strip_prefix("__libc_").unwrap_or(&n);
    ELF_SUSPICIOUS.iter().any(|s| n == *s)
}

pub fn packer_section_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    PACKER_SECTIONS.iter().any(|p| n.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_injection_apis() {
        assert!(match_pe_import("KERNEL32.dll", "CreateRemoteThread"));
        assert!(!match_pe_import("KERNEL32.dll", "GetLastError"));
    }

    #[test]
    fn flags_ptrace() {
        assert!(match_elf_symbol("ptrace"));
        assert!(!match_elf_symbol("printf"));
    }
}
