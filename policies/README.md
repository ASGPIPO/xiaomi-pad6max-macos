# Root Policy Metadata (`policies/`)

To keep this open-source repository 100% free of Apple-derived binary payloads,
`manifest.header.bin` and `trusted-key.bin` are **not** stored in git.

Each subdirectory (`OS/`, `SystemOS/`, `App/`) retains only pure-JSON
verification metadata (`verification.json`: expected volume UUID, byte size,
and SHA-256 checksum).

When building `root-policies.bin` locally:
1. Supply your own legally obtained macOS `26C5035r` IPSW;
2. Extract `OS`, `SystemOS`, and `App` APFS images and build `.vroot` tables
   using upstream UniXNU tooling;
3. Verify the resulting `VROOTB01` bundle structurally with:
   ```bash
   python3 yudi_cli.py root-policies <path/to/root-policies.bin>
   ```
