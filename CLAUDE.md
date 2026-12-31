@AGENTS.md

# wallet-tool

The shared rules come from [coding-rules](https://github.com/code-agent-43824/coding-rules).
Keep project-specific instructions here when refreshing the canonical file.

## Development commands

Use Python 3.11+ from the repository root. The dev container uses Python 3.12.
Install test dependencies with `python -m pip install -r requirements-dev.txt`,
then run `python -m pytest`. For a local build, install `requirements-build.txt`
and run `pyinstaller --onefile main.py`. Check the executable with `--version`.
See `README.md` for the vendor library configuration.

## What this is

A one-shot CLI over the vendor PKCS#11 library `wtpkcs11ecp`, which drives a Rutoken
hardware wallet. Every invocation loads the library, does one thing, and exits. There is no
daemon, no config file, no state on disk.

There is no `pyca/pkcs11` or any other binding — the whole FFI layer is hand-written
`ctypes` in three files, and that is where the sharp edges are.

## Layout

| File | Role |
| --- | --- |
| `main.py` | `argparse` setup, PIN input, and one flat chain of `if`s that picks the command |
| `commands.py` | Command logic and console output |
| `version.py` | `__version__`, the only place the version lives — see Version discipline below |
| `pkcs11.py` | Loads the shared library; the `@pkcs11_command` decorator |
| `pkcs11_structs.py` | `CK_*` structures and every PKCS#11 constant the tool uses |
| `pkcs11_definitions.py` | `define_pkcs11_functions()` — `argtypes`/`restype` for each `C_*` call |
| `scripts/download_wtpkcs11ecp.py` | Fetches a pinned vendor library from the versioned static archive |

## The command pattern

Every command is a **pair** of functions, and the split exists for the tests:

```python
@pkcs11_command                     # loads the library, passes it as the first argument
def sign(pkcs11, wallet_id=0, ...):
    return run_command_sign(pkcs11, wallet_id=wallet_id, ...)

def run_command_sign(pkcs11, wallet_id=0, ...):   # the real body; takes the library as a parameter
    define_pkcs11_functions(pkcs11)
    ...
    return EXIT_OK
```

`main.py` imports and calls the decorated name. Tests either monkeypatch
`pkcs11.load_pkcs11_lib` and call the decorated name, or call `run_command_*` directly with
a `SimpleNamespace` mock. **Keep both halves when you add a command** — a body written
straight into the decorated function is untestable here.

`define_pkcs11_functions(pkcs11)` must be the first line of every `run_command_*`. It is
what installs `argtypes`/`restype`; without it `ctypes` guesses, and pointer arguments get
truncated to 32 bits on 64-bit builds. Tests neutralise it
(`monkeypatch.setattr(commands, 'define_pkcs11_functions', lambda x: None)`) because a
`SimpleNamespace` has nowhere to put those attributes.

Inside a body, the session comes from a context manager rather than being opened by hand:

| Helper | Use |
| --- | --- |
| `pkcs11_library` | `C_Initialize`/`C_Finalize` only, for commands that need no session |
| `wallet_session` | Opens the session and, given a PIN, logs in — when nothing needs checking first |
| `logged_in_user` | Just the login, for commands that validate before spending a PIN attempt |

`wallet_session` yields `None` and `pkcs11_library` yields `False` when they could not get
that far; the message is already printed, so the command returns `EXIT_ERROR`. Unwinding
(`C_Logout` → `C_CloseSession` → `C_Finalize`) happens in their `finally`, never in the
command. Errors elsewhere are **printed, not raised**, and the function returns `EXIT_ERROR`.

## Non-obvious couplings

**Struct packing is per-platform, and inconsistently so.** `CK_INFO`, `CK_SLOT_INFO`,
`CK_TOKEN_INFO`, `CK_TOKEN_INFO_EXTENDED` and `CK_VERSION` set `_pack_ = 1` **only on
Windows**; `CK_ATTRIBUTE` and `CK_MECHANISM` set it **always**. That asymmetry is what the
vendor library expects. Adding `_pack_` to the first group unconditionally, or dropping it
from the second, silently misaligns fields — the calls still return `CKR_OK` and the values
come back wrong.

Every `_pack_` is paired with `_layout_ = "ms"`, which names the layout `_pack_` already
forced and silences CPython's deprecation of the implicit default (an import error from
Python 3.19). **A new `_pack_` must come with `_layout_`** — `tests/test_struct_layout.py`
fails otherwise, and also pins that the packed structures carry no padding.

**Reading an attribute takes two `C_GetAttributeValue` calls.** `safe_get_attributes()`
asks for the length first (`pValue=None`), allocates, then asks again. It returns `None` for
the whole object on `CKR_OBJECT_HANDLE_INVALID` and skips an attribute whose length comes
back as `(CK_ULONG)-1`. Use this helper for ordinary attributes.
`_read_mnemonic` handles the secret phrase separately so it can zero the entire buffer
and report a failed read even when the subsequent lock succeeds.
`CKA_KEY_TYPE` is the one attribute it decodes, into an `int` using `sys.byteorder`;
everything else stays `bytes`.

**`key-number` is a one-based position.** `collect_key_pairs` defines the order for
`--list-keys`, `--delete-key` and `--sign`. Public entries always come first. Login
adds matching private keys by nonempty `CKA_ID` and appends unmatched private
entries. Both groups are sorted by ID, preserving discovery order for ties.
Refresh the listing when the token contents change.

**Key derivation for `--import-key` happens in Python, not on the token.**
`run_command_import_keys` does BIP39 itself — `PBKDF2-HMAC-SHA512(mnemonic, b"mnemonic",
2048)`, then `HMAC-SHA512(b"Bitcoin seed", seed)` split into master key and chain code — and
ships the result via `C_CreateObject` with `CKK_VENDOR_BIP32`. Generation with
`--get-mnemonic` is the opposite: the token does everything through the vendor mechanism
`CKM_VENDOR_BIP32_WITH_BIP39_KEY_PAIR_GEN` and the phrase is read back off the token. The
two paths must agree on the attribute template or an imported key will not behave like a
generated one.

**Secrets are wiped by hand.** Mnemonics, seeds and master keys live in `bytearray`s that
the `finally` block clears with `_zero_bytearray()`, and the `ctypes` buffers handed to the
library are cleared with `ctypes.memset` right after. `bytes` is immutable and cannot be
wiped — keep those buffers `bytearray`, and add a new secret to both lists in `finally`.

**BIP32 key templates carry the secp256k1 OID.** `SECP256K1_OID_DER` (`1.3.132.0.10`) goes
into `CKA_EC_PARAMS` for vendor BIP32 keys, matching both the `"Bitcoin seed"` derivation in
`run_command_import_keys` and the vendor's own samples in the `3rdparty` release, which use
`secp256k1Oid` and offer secp256r1 only as a commented alternative. The project used that
alternative until `8d2bdc1`; keys created before it are on the other curve, so one mnemonic
imported before and after yields different keys.

## Pitfalls

**The library is looked up next to `sys.executable`, not the working directory.**
`load_pkcs11_lib()` builds its path from `os.path.dirname(sys.executable)`. In a PyInstaller
`--onefile` build that is `dist/`, which is why CI copies the `.so`/`.dll`/`.dylib` there and
why it works. Running `python main.py` from a checkout looks beside the **Python
interpreter**. Without the library there, commands that access the token will fail to load it.

**Commands report failure through the exit code.** `run_command_*` returns `EXIT_OK` or
`EXIT_ERROR`, the decorated wrapper passes it through, and `main()` ends in `sys.exit`.
Running with no command prints help and exits 1 — a usage error, not a successful run.
A new command must return a code on **every** path; a bare `return` reads as `None`, which
`sys.exit` treats as success. The build workflows still match on output rather than the
status, which is why `grep -F "Library Description: ..."` is still there.

**Console strings are asserted by the tests.** Output is Russian and several tests match on
it — `"Нет подключенного кошелька" in captured.out`, `out.count("Ключ №") == 2`,
`"--key-number" in err`. Rewording a message means updating the test in the same change.

**`--force` deletes every object on the token**, not just key pairs, and needs the PIN.
`--force` and `--key-number` are mutually exclusive, rejected in both `main.py` and
`run_command_delete_key_pair`.

**`--pin` and `--new-pin` are `nargs='?'`, so three states are distinct**: a value, the flag
with no value (`PROMPT` sentinel), and the flag absent (`None`). `resolve_secret()` turns
those into a PIN, asking via `getpass` on a terminal and reading one stdin line otherwise.
Only `--list-keys` passes `required=False`, which is what keeps `--list-keys` with no `--pin`
from consuming a line of stdin — every other command asks. Comparing `args.pin` against
`None` alone would collapse the last two states and reintroduce the leak.

## Tests

Run `python -m pytest` from the repository root. Unit tests use real `ctypes`
buffers with simulated PKCS#11 functions. Reuse `tests/key_objects.py` for
listing and key selection tests. The default run skips `tests/e2e/`.

## What is not in this repository

- The `wtpkcs11ecp` library itself — fetched from the versioned static archive, never committed.
- Any linter, formatter or type checker, and any config for one.
- A `requirements.txt` for running the tool: it has no runtime dependencies beyond the
  standard library.
- Any way to exercise the token without hardware.

## Settled decisions

- **The vendor library `wtpkcs11ecp` is never committed.** It is fetched by
  `scripts/download_wtpkcs11ecp.py` from the versioned static archive and is covered
  by `.gitignore` (`*.so`, `*.dll`, `*.dylib`). Each artifact is pinned by SHA-256 in
  the repository. The archive URLs are deployment configuration (repo variables /
  env), never stored in the code. Reason: vendor binaries and infrastructure stay
  out of git, while SHA-256 pins make the build reproducible regardless of where
  the archive lives.
- **Console output, error messages and CLI help are in Russian; identifiers are in English.**
  Reason: the tool is used by Russian-speaking operators. Tests assert on the exact
  Russian strings, so a wording change is a change in two places.
- **Every command re-runs `C_Initialize` / `C_Finalize` and opens its own session.**
  There is no long-lived handle and no daemon. Reason: the process is a one-shot CLI; a
  crashed command must not leave the token logged in.
- **`main.py` dispatches with a plain chain of `if`s, not subparsers.** Reason: every
  command is a flag on one flat namespace, and the shape is asserted by the tests. Each
  branch returns the command's exit code, which `main()` hands to `sys.exit`.
- **No linter, no formatter, no changelog** — nothing gates the trunk except `pytest`;
  release history lives in GitHub Releases. Do not add one without the owner's decision.

## Version discipline

`version.py` holds `__version__` and is the only place the number lives; `main.py` imports
it for `--version`. It carries the version the **next** release will have, so raise it in
the change that readies the release, not after. Releases are tagged `vMAJOR.MINOR`
and are cut by hand on GitHub.
Publishing one triggers `.github/workflows/release.yml`, which builds and attaches the
artifacts. Publishing a release is **the owner's action** — an agent never cuts a release.

## Deployment

A push to the trunk builds executables for Linux, macOS and Windows; nothing is published
from it. Artifacts reach users only when the owner publishes a GitHub Release.

The vendor archive is separate static infrastructure maintained by the archive owner
(Watson). Version directories are immutable: publish a new directory, verify every
required file over HTTPS, then update the pinned version (repo variable) and SHA-256
in the repository. Never replace a file at an existing versioned URL.

## What the owner reviews

**Everything that touches the token is verified by the owner on real hardware.** The default
suite uses PKCS#11 mocks. The owner runs the destructive hardware suite on a dedicated
token following `tests/e2e/README.md`.

Pause and hand over to the owner after any change to key generation, key import, signing,
deletion or the PIN, and say plainly in the report that the change was not run against
hardware.
