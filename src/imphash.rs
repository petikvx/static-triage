//! Import hash (imphash) au format [pefile](https://github.com/erocarrera/pefile) / Mandiant.
//!
//! Chaîne `dll.fonction,dll.fonction,...` en minuscules, MD5.
//! L’extension `.dll` / `.ocx` / `.sys` est retirée du nom de bibliothèque.
//! Les imports par ordinal passent par les tables oleaut32 / ws2_32, sinon `ordN`.

use goblin::pe::import::Import;

const EXTS: &[&str] = &["dll", "ocx", "sys"];

/// ws2_32 / wsock32 — ordinaux publics Windows.
const WS2_32: &[(u16, &str)] = &[
    (1, "accept"),
    (2, "bind"),
    (3, "closesocket"),
    (4, "connect"),
    (5, "getpeername"),
    (6, "getsockname"),
    (7, "getsockopt"),
    (8, "htonl"),
    (9, "htons"),
    (10, "ioctlsocket"),
    (11, "inet_addr"),
    (12, "inet_ntoa"),
    (13, "listen"),
    (14, "ntohl"),
    (15, "ntohs"),
    (16, "recv"),
    (17, "recvfrom"),
    (18, "select"),
    (19, "send"),
    (20, "sendto"),
    (21, "setsockopt"),
    (22, "shutdown"),
    (23, "socket"),
    (24, "GetAddrInfoW"),
    (25, "GetNameInfoW"),
    (26, "WSApSetPostRoutine"),
    (27, "FreeAddrInfoW"),
    (28, "WPUCompleteOverlappedRequest"),
    (29, "WSAAccept"),
    (30, "WSAAddressToStringA"),
    (31, "WSAAddressToStringW"),
    (32, "WSACloseEvent"),
    (33, "WSAConnect"),
    (34, "WSACreateEvent"),
    (35, "WSADuplicateSocketA"),
    (36, "WSADuplicateSocketW"),
    (37, "WSAEnumNameSpaceProvidersA"),
    (38, "WSAEnumNameSpaceProvidersW"),
    (39, "WSAEnumNetworkEvents"),
    (40, "WSAEnumProtocolsA"),
    (41, "WSAEnumProtocolsW"),
    (42, "WSAEventSelect"),
    (43, "WSAGetOverlappedResult"),
    (44, "WSAGetQOSByName"),
    (45, "WSAGetServiceClassInfoA"),
    (46, "WSAGetServiceClassInfoW"),
    (47, "WSAGetServiceClassNameByClassIdA"),
    (48, "WSAGetServiceClassNameByClassIdW"),
    (49, "WSAHtonl"),
    (50, "WSAHtons"),
    (51, "gethostbyaddr"),
    (52, "gethostbyname"),
    (53, "getprotobyname"),
    (54, "getprotobynumber"),
    (55, "getservbyname"),
    (56, "getservbyport"),
    (57, "gethostname"),
    (58, "WSAInstallServiceClassA"),
    (59, "WSAInstallServiceClassW"),
    (60, "WSAIoctl"),
    (61, "WSAJoinLeaf"),
    (62, "WSALookupServiceBeginA"),
    (63, "WSALookupServiceBeginW"),
    (64, "WSALookupServiceEnd"),
    (65, "WSALookupServiceNextA"),
    (66, "WSALookupServiceNextW"),
    (67, "WSANSPIoctl"),
    (68, "WSANtohl"),
    (69, "WSANtohs"),
    (70, "WSAProviderConfigChange"),
    (71, "WSARecv"),
    (72, "WSARecvDisconnect"),
    (73, "WSARecvFrom"),
    (74, "WSARemoveServiceClass"),
    (75, "WSAResetEvent"),
    (76, "WSASend"),
    (77, "WSASendDisconnect"),
    (78, "WSASendTo"),
    (79, "WSASetEvent"),
    (80, "WSASetServiceA"),
    (81, "WSASetServiceW"),
    (82, "WSASocketA"),
    (83, "WSASocketW"),
    (84, "WSAStringToAddressA"),
    (85, "WSAStringToAddressW"),
    (86, "WSAWaitForMultipleEvents"),
    (87, "WSCDeinstallProvider"),
    (88, "WSCEnableNSProvider"),
    (89, "WSCEnumProtocols"),
    (90, "WSCGetProviderPath"),
    (91, "WSCInstallNameSpace"),
    (92, "WSCInstallProvider"),
    (93, "WSCUnInstallNameSpace"),
    (94, "WSCUpdateProvider"),
    (95, "WSCWriteNameSpaceOrder"),
    (96, "WSCWriteProviderOrder"),
    (97, "freeaddrinfo"),
    (98, "getaddrinfo"),
    (99, "getnameinfo"),
    (101, "WSAAsyncSelect"),
    (102, "WSAAsyncGetHostByAddr"),
    (103, "WSAAsyncGetHostByName"),
    (104, "WSAAsyncGetProtoByNumber"),
    (105, "WSAAsyncGetProtoByName"),
    (106, "WSAAsyncGetServByPort"),
    (107, "WSAAsyncGetServByName"),
    (108, "WSACancelAsyncRequest"),
    (109, "WSASetBlockingHook"),
    (110, "WSAUnhookBlockingHook"),
    (111, "WSAGetLastError"),
    (112, "WSASetLastError"),
    (113, "WSACancelBlockingCall"),
    (114, "WSAIsBlocking"),
    (115, "WSAStartup"),
    (116, "WSACleanup"),
    (151, "__WSAFDIsSet"),
    (500, "WEP"),
];

/// oleaut32 — ordinaux publics les plus courants (alignés pefile).
const OLEAUT32: &[(u16, &str)] = &[
    (2, "SysAllocString"),
    (3, "SysReAllocString"),
    (4, "SysAllocStringLen"),
    (5, "SysReAllocStringLen"),
    (6, "SysFreeString"),
    (7, "SysStringLen"),
    (8, "VariantInit"),
    (9, "VariantClear"),
    (10, "VariantCopy"),
    (11, "VariantCopyInd"),
    (12, "VariantChangeType"),
    (13, "VariantTimeToDosDateTime"),
    (14, "DosDateTimeToVariantTime"),
    (15, "SafeArrayCreate"),
    (16, "SafeArrayDestroy"),
    (17, "SafeArrayGetDim"),
    (18, "SafeArrayGetElemsize"),
    (19, "SafeArrayGetUBound"),
    (20, "SafeArrayGetLBound"),
    (21, "SafeArrayLock"),
    (22, "SafeArrayUnlock"),
    (23, "SafeArrayAccessData"),
    (24, "SafeArrayUnaccessData"),
    (25, "SafeArrayGetElement"),
    (26, "SafeArrayPutElement"),
    (27, "SafeArrayCopy"),
    (28, "DispGetParam"),
    (29, "DispGetIDsOfNames"),
    (30, "DispInvoke"),
    (31, "CreateDispTypeInfo"),
    (32, "CreateStdDispatch"),
    (33, "RegisterActiveObject"),
    (34, "RevokeActiveObject"),
    (35, "GetActiveObject"),
    (36, "SafeArrayAllocDescriptor"),
    (37, "SafeArrayAllocData"),
    (38, "SafeArrayDestroyDescriptor"),
    (39, "SafeArrayDestroyData"),
    (40, "SafeArrayRedim"),
    (41, "SafeArrayAllocDescriptorEx"),
    (42, "SafeArrayCreateEx"),
    (43, "SafeArrayCreateVectorEx"),
    (44, "SafeArraySetRecordInfo"),
    (45, "SafeArrayGetRecordInfo"),
    (46, "VarParseNumFromStr"),
    (47, "VarNumFromParseNum"),
    (48, "VarI2FromUI1"),
    (49, "VarI2FromI4"),
    (50, "VarI2FromR4"),
    (51, "VarI2FromR8"),
    (52, "VarI2FromCy"),
    (53, "VarI2FromDate"),
    (54, "VarI2FromStr"),
    (55, "VarI2FromDisp"),
    (56, "VarI2FromBool"),
    (57, "SafeArraySetIID"),
    (58, "VarI4FromUI1"),
    (59, "VarI4FromI2"),
    (60, "VarI4FromR4"),
    (61, "VarI4FromR8"),
    (62, "VarI4FromCy"),
    (63, "VarI4FromDate"),
    (64, "VarI4FromStr"),
    (65, "VarI4FromDisp"),
    (66, "VarI4FromBool"),
    (67, "SafeArrayGetIID"),
    (68, "VarR4FromUI1"),
    (69, "VarR4FromI2"),
    (70, "VarR4FromI4"),
    (71, "VarR4FromR8"),
    (72, "VarR4FromCy"),
    (73, "VarR4FromDate"),
    (74, "VarR4FromStr"),
    (75, "VarR4FromDisp"),
    (76, "VarR4FromBool"),
    (77, "SafeArrayGetVartype"),
    (78, "VarR8FromUI1"),
    (79, "VarR8FromI2"),
    (80, "VarR8FromI4"),
    (81, "VarR8FromR4"),
    (82, "VarR8FromCy"),
    (83, "VarR8FromDate"),
    (84, "VarR8FromStr"),
    (85, "VarR8FromDisp"),
    (86, "VarR8FromBool"),
    (87, "VarFormat"),
    (88, "VarDateFromUI1"),
    (89, "VarDateFromI2"),
    (90, "VarDateFromI4"),
    (91, "VarDateFromR4"),
    (92, "VarDateFromR8"),
    (93, "VarDateFromCy"),
    (94, "VarDateFromStr"),
    (95, "VarDateFromDisp"),
    (96, "VarDateFromBool"),
    (97, "VarFormatDateTime"),
    (98, "VarCyFromUI1"),
    (99, "VarCyFromI2"),
    (100, "VarCyFromI4"),
    (101, "VarCyFromR4"),
    (102, "VarCyFromR8"),
    (103, "VarCyFromDate"),
    (104, "VarCyFromStr"),
    (105, "VarCyFromDisp"),
    (106, "VarCyFromBool"),
    (107, "VarFormatNumber"),
    (108, "VarBstrFromUI1"),
    (109, "VarBstrFromI2"),
    (110, "VarBstrFromI4"),
    (111, "VarBstrFromR4"),
    (112, "VarBstrFromR8"),
    (113, "VarBstrFromCy"),
    (114, "VarBstrFromDate"),
    (115, "VarBstrFromDisp"),
    (116, "VarBstrFromBool"),
    (117, "VarFormatPercent"),
    (118, "VarBoolFromUI1"),
    (119, "VarBoolFromI2"),
    (120, "VarBoolFromI4"),
    (121, "VarBoolFromR4"),
    (122, "VarBoolFromR8"),
    (123, "VarBoolFromDate"),
    (124, "VarBoolFromCy"),
    (125, "VarBoolFromStr"),
    (126, "VarBoolFromDisp"),
    (127, "VarFormatCurrency"),
    (128, "VarWeekdayName"),
    (129, "VarMonthName"),
    (130, "VarUI1FromI2"),
    (131, "VarUI1FromI4"),
    (132, "VarUI1FromR4"),
    (133, "VarUI1FromR8"),
    (134, "VarUI1FromCy"),
    (135, "VarUI1FromDate"),
    (136, "VarUI1FromStr"),
    (137, "VarUI1FromDisp"),
    (138, "VarUI1FromBool"),
    (139, "VarFormatFromTokens"),
    (140, "VarTokenizeFormatString"),
    (141, "VarAdd"),
    (142, "VarAnd"),
    (143, "VarDiv"),
    (144, "DllCanUnloadNow"),
    (145, "DllGetClassObject"),
    (146, "DispCallFunc"),
    (147, "VariantChangeTypeEx"),
    (148, "SafeArrayPtrOfIndex"),
    (149, "SysStringByteLen"),
    (150, "SysAllocStringByteLen"),
    (161, "OleLoadPictureEx"),
    (162, "OleLoadPictureFileEx"),
    (163, "SafeArrayCreateVector"),
    (186, "OleCreatePictureIndirect"),
    (211, "OleCreateFontIndirect"),
    (216, "OleTranslateColor"),
    (277, "LoadTypeLib"),
    (278, "LoadTypeLibEx"),
    (279, "LoadRegTypeLib"),
    (280, "QueryPathOfRegTypeLib"),
    (281, "LHashValOfNameSys"),
    (282, "LHashValOfNameSysA"),
    (283, "RegisterTypeLib"),
    (284, "UnRegisterTypeLib"),
    (411, "OleIconToCursor"),
];

pub fn strip_lib_ext(dll: &str) -> String {
    let lower = dll.to_ascii_lowercase();
    if let Some((stem, ext)) = lower.rsplit_once('.') {
        if EXTS.contains(&ext) {
            return stem.to_string();
        }
    }
    lower
}

fn lookup(table: &'static [(u16, &'static str)], ord: u16) -> Option<&'static str> {
    table
        .binary_search_by_key(&ord, |row| row.0)
        .ok()
        .map(|i| table[i].1)
}

pub fn ordinal_name(lib: &str, ordinal: u16) -> String {
    let hit = match lib {
        "ws2_32" | "wsock32" => lookup(WS2_32, ordinal),
        "oleaut32" => lookup(OLEAUT32, ordinal),
        _ => None,
    };
    match hit {
        Some(n) => n.to_ascii_lowercase(),
        None => format!("ord{ordinal}"),
    }
}

pub fn import_token(dll: &str, name: &str, ordinal: u16) -> String {
    let lib = strip_lib_ext(dll);
    let func = if name.starts_with("ORDINAL ") || name.is_empty() {
        ordinal_name(&lib, ordinal)
    } else {
        name.to_ascii_lowercase()
    };
    format!("{lib}.{func}")
}

pub fn imphash(imports: &[Import<'_>]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let joined = imports
        .iter()
        .map(|imp| import_token(imp.dll, imp.name.as_ref(), imp.ordinal))
        .collect::<Vec<_>>()
        .join(",");
    Some(crate::hashutil::md5_hex(joined.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_dll_ext() {
        assert_eq!(strip_lib_ext("KERNEL32.dll"), "kernel32");
        assert_eq!(strip_lib_ext("ntdll"), "ntdll");
    }

    #[test]
    fn canonical_string_hash() {
        let s = "kernel32.loadlibrarya,kernel32.getprocaddress";
        assert_eq!(
            crate::hashutil::md5_hex(s.as_bytes()),
            "87bed5a7cba00c7e1f4015f1bdae2183"
        );
        assert_eq!(
            import_token("KERNEL32.dll", "LoadLibraryA", 0),
            "kernel32.loadlibrarya"
        );
    }

    #[test]
    fn ws2_ordinal() {
        assert_eq!(ordinal_name("ws2_32", 23), "socket");
        assert_eq!(ordinal_name("ws2_32", 9999), "ord9999");
    }
}
