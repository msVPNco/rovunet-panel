Unsigned Rovunet v2.3.2 candidate for the existing Windows signing vault.
Exact source: ab285681d87fd4a9c536891324fc3f0d0a049937
CI: https://github.com/msVPNco/rovunet-panel/actions/runs/52503435256
Manifest SHA256: e3b397a41b7cf6d560b5faff1fdb4d34c5c62ef9aef7daf703a1968dba47c327
Windows vault helper SHA256: 601e593204de16bb5bdf90c313b59f4f6d5765659350b461e644b96065df426f
Review TEST-SCOPE.txt and the release acceptance evidence before authorizing signing.
When the owner authorizes these exact bytes, use PowerShell 7 under the original vault account.
pwsh -NoProfile -File .\SIGN-CANDIDATE.ps1 -ExpectedManifestSha256 e3b397a41b7cf6d560b5faff1fdb4d34c5c62ef9aef7daf703a1968dba47c327 -ExpectedHelperSha256 601e593204de16bb5bdf90c313b59f4f6d5765659350b461e644b96065df426f
The authentic signature and final exact-package acceptance are required for publication.
