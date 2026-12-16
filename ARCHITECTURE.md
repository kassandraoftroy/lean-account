# Architecture

A short map of how the account works. The [README](README.md) has the details.

The account has three parts:

1. **The account address.** It holds the funds and a list of keys.
2. **The wallet code.** It decides when a transaction is approved. It can be replaced.
3. **Authenticators.** These are separate contracts. Each one checks signatures for one kind of key.

## The account in one picture

The example account below has two keys. Either key controls the account on its own.

```mermaid
flowchart LR
    subgraph ACC["Account, one address"]
        CODE["Wallet code<br/>replaceable"]
        subgraph LIST["Key list, in the account's storage"]
            K0["Key 0<br/>id, config, authenticator"]
            K1["Key 1<br/>id, config, authenticator"]
        end
    end

    subgraph AUTH["Authenticators, separate contracts"]
        AO["AllOf<br/>every member key must sign"]
        EV["EcdsaVerifier"]
        LV["LeanSphincsVerifier"]
    end

    CODE -->|"reads"| LIST
    K0 -->|"authenticator"| AO
    K1 -->|"authenticator"| LV
    AO -->|"member"| EV
    AO -->|"member"| LV
```

- Each key stores the address of its authenticator. That address is the only link from the account to an
  authenticator.
- `AllOf` is an authenticator like the others. Its key stands for several member keys, and all of them must
  sign.
- The default account has one key: an `AllOf` key over an ECDSA key and a leanSPHINCS key.

## How keys are stored

The key list is in the account's own storage, at a fixed location named `SIGNER_STORAGE`. Every wallet code
reads the same location, so the keys survive a change of wallet code.

A key has three fields:

| Field | Size | What it is |
| --- | --- | --- |
| `id` | 32 bytes | Names the key under its authenticator. |
| `config` | 12 bytes | Reserved. It must be zero today. |
| `authenticator` | 20 bytes | The address of the contract that checks this key's signatures. |

What goes in `id` depends on the authenticator:

| Authenticator | `id` |
| --- | --- |
| `EcdsaVerifier` | The signer's address |
| `LeanSphincsVerifier` | The hash of the public key |
| `AllOf` | The hash of its member keys |

The account does not store a leanSPHINCS public key or the members of an `AllOf` key. The signature carries
them, and the authenticator checks them against the hash in `id`.

## How a transaction is approved

```mermaid
sequenceDiagram
    participant S as Sender
    participant A as Account
    participant K as Authenticator of that key

    S->>A: Transaction, key number, signature
    Note over A: Read that key from the key list
    A->>K: Did key id sign this transaction?
    K-->>A: Yes or no
    Note over A: On yes, approve and run the transaction
```

`AllOf` passes the question on to the authenticator of each member key. It answers yes only when all of
them do.

The question depends on the transaction type:

| Transaction type | What the account asks the authenticator |
| --- | --- |
| ERC-4337 | "Is this a valid signature for key `id`?" The call is `verify`. |
| Frames (EIP-8141) | "Which proofs does key `id` need?" The call is `frameClaims`. The protocol checks the proofs, and the account checks that the transaction has them. |

## What can change

| Action | Call | What changes | What stays |
| --- | --- | --- | --- |
| Rotate keys | `setSigners`, or `setSigners4337` on ERC-4337 | The key list | The address and the wallet code |
| Change wallet | `migrate` | The wallet code | The address and the key list |

One current key approves either action. A new key has to prove itself before it joins the list. Before a
migration, the new wallet code confirms that it can use the current keys.

## Where the code is

| Part | File |
| --- | --- |
| Key record and storage location | [`src/interfaces/IPortableAccountCore.sol`](src/interfaces/IPortableAccountCore.sol) |
| Wallet code for Frames, the first code of every new account | [`src/LeanAccount.sol`](src/LeanAccount.sol) |
| Wallet code for Frames and ERC-4337 | [`src/LeanAccountWith4337.sol`](src/LeanAccountWith4337.sol) |
| Authenticators | [`src/verifiers/`](src/verifiers) |
| Account creation, at an address fixed by the first key list | [`src/UniversalAccountFactory.sol`](src/UniversalAccountFactory.sol) |
