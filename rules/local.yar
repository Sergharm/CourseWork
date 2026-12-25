rule ELF_Network {
    meta:
        description = "В ELF есть имена функций создания сокета и сетевого обмена."
    strings:
        $socket = "socket" fullword
        $io1 = "connect" fullword
        $io2 = "sendto" fullword
        $io3 = "recvfrom" fullword
    condition:
        uint32(0) == 0x464c457f and $socket and any of ($io*)
}

rule ELF_Debug {
    meta:
        description = "В файле есть имя секции с отладочной информацией."
    strings:
        $info = ".debug_info"
    condition:
        uint32(0) == 0x464c457f and $info
}

rule Web_Address {
    meta:
        description = "Обнаружена строка с префиксом HTTP или HTTPS."
    strings:
        $http = "http://" nocase
        $https = "https://" nocase
    condition:
        any of them
}

rule Demo_Marker {
    meta:
        description = "Найдена контрольная метка LinuxSandbox для проверки работы YARA."
    strings:
        $marker = "LINUXSANDBOX_DEMO_V1"
    condition:
        $marker
}
