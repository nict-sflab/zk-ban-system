# zk-ban-system

Client and server components for zk-ban.  
This repository includes example **GM** (Group Manager) and **Verifier** servers, and a **Signer** CLI tool.

## Dependencies

- Go 1.26.8 or later
- GCC
- Nix (optional)

The local module replacements expect `zk-ban` and `linkg16` alongside this repository.

## Running the Example Servers

### Using nix-shell

Run the following commands:

```sh
cd ./example
nix-shell
```

### Manually

#### 1. Compile the circuit & set up keys

First, compile the circuit and generate the keys:

```sh
cd ./dump/
go run .
```

This creates `dump/group-secret.key` if absent and reuses it on subsequent runs. The example GM loads this same secret key: the non-revocation circuit is bound to its public key. Keep the secret key private; distribute only the circuit files, prover/verifier keys, metadata, and `.bin.gpk` files to signers and verifiers.

The metadata now records the maximum number of periods and sessions, rather than a pseudonym count per period. Configure these in `zk-ban/core/params.go` before generating keys. After upgrading zk-ban, regenerate keys and run `go run . import` in `./example/signer/`. Keys and signer state from the previous protocol require fresh setup and registration.

#### 2. Example GM server

If you are using Firebase, obtain a `serviceAccount.json` by following the [Firebase Admin SDK setup guide](https://firebase.google.com/docs/admin/setup), and save it to `./example/gm/`.

Then run:

```sh
cd ./example/gm/
go run .              # with Firebase
go run -tags debug .  # for debug
```

This starts the GM server at `http://localhost:8080/`.

#### 3. Example Verifier server

Run the verifier server with:

```sh
cd ./example/verifier/
go run .
```

This also serves a web page at `https://localhost:8000/` for signing with the Signer app.

The revocation admin page is at `http://localhost:8000/admin`. On revocation, the Verifier installs the GM's versioned, signed accumulator list and reconstructs its LinkG16 verification inputs; authentication checks only current-period revocations. Non-revocation proofs are generated for each listed period before signing or updating credentials.

## Using the Example Signer CLI

### 1. Register

```sh
cd ./example/signer/
go run . join --token 'token'
```

- If you use Firebase, pass a **Firebase User ID Token** via `--token`.
- Otherwise, any arbitrary string can be used as the token for testing.

### 2. Authenticate

```sh
cd ./example/signer/
go run . sign --count count --message message
```

- `count` is an integer (e.g., `0`).
- `message` is a string (e.g., `"hello"`).

### 3. Update credentials (one-time)

```sh
cd ./example/signer/
go run . update
```

### 4. Update credentials (daemon mode)

```sh
cd ./example/signer/
go run . daemon
```

## Disclaimer

This is research-quality code. **Do not use in production.**
