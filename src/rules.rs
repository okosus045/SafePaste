const RULES:[(&str,&str,&str,&str);7]=[
("delete","high",r#"\b(?:rm|rmdir|del|erase|remove-item|clear-content|shred)\b|\bfind\b[^\r\n]{0,200}\s-delete\b"#,"Possible removal or clearing of files."),
("disk-reset","high",r#"\b(?:diskpart|format-volume|clear-disk|mkfs(?:\.\w+)?|wipefs|fdisk|format)\b|\bdd\b[^\r\n]{0,200}\bof\s*="#,"Possible disk, partition or format operation."),
("system-change","warning",r#"\b(?:sudo|doas|runas|chmod|chown|icacls|takeown|shutdown|reboot|stop-computer|restart-computer|set-executionpolicy|reg\s+(?:add|delete))\b"#,"Possible privilege, permission or system-state change."),
("network","warning",r#"\b(?:curl(?:\.exe)?|wget|invoke-webrequest|invoke-restmethod|irm|iwr|bitsadmin|certutil|start-bitstransfer|scp|sftp)\b"#,"Possible network access or file transfer."),
("execution","high",r#"\b(?:invoke-expression|iex|eval|exec|start-process|rundll32|regsvr32|mshta|wscript|cscript)\b|\b(?:powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?|bash|sh)\s+(?:[-/](?:c|command|encodedcommand|enc|e)\b)"#,"Possible dynamic, indirect or interpreter-based execution."),
("credential","high",r#"\b(?:password|passwd|passphrase|api[_-]?key|access[_-]?token|client[_-]?secret|secret|authorization)\s*[:=]|(?:--(?:password|token|api-key|secret)|-Password|-Credential)\s*(?:=|\s)|\b(?:bearer|basic)\s+[A-Za-z0-9._+/=-]{5,}"#,"Possible credential literal. Do not share it in command arguments or logs."),
("encoded-input","warning",r#"\b(?:frombase64string|base64\s+(?:-d|--decode)|encodedcommand|certutil\s+-decode)\b"#,"Encoded or decoded input can obscure what will be executed."),
];
