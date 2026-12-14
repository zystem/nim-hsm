version       = "0.0.1"
author        = "zystem"
description   = "hsmgate written again in Nim (see SPEC.md)"
license       = "MIT"
srcDir        = "src"
bin           = @["nimhsm"]
requires "nim >= 2.0.0", "bearssl >= 0.3.1", "bearssl_tls >= 0.1.3", "yaml >= 2.2.0"
