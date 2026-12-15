# Anonymization

Headgate can remove client addresses and query data from events at the source, before anything is stored or sent. This page says what it changes, what the tokens protect against, and what they do not.

Anonymization lowers risk. It does not make data anonymous in the legal sense, and it does not make an institution compliant with any law or standard.

The library is `internal/anonymize`. The command-line flags `-anonymize`, `-key-file` and `-keep-query-params` come with the v0.1 command-line interface (HG-010). Until then, `headgate summarize -anonymize` only shortens addresses to their network and uses no key.

## What changes in an event

| Field | When anonymized |
|---|---|
| `client_ip` | Removed. |
| `client_key` | The address's token, such as `h1:86cfaec8635532e2d75eaf8c50d6f4f7`. If the logged client is a host name rather than an address, the host name's token. |
| `client_prefix` | Depends on the prefix mode (see below). It is never longer than /24 for IPv4 or /48 for IPv6. |
| `client_prefix_key` | The prefix's token, in `hash` mode only. |
| `raw_query` | Removed, except parameters whose names are on the keep list. Kept parameters stay as logged. |
| `referrer` | User name, password, query and fragment are removed. If the host is an IP address, it becomes that address's token. |
| `path`, `raw_query`, `host`, `user_agent`, `referrer` | Every textual form of the client's address is replaced by its token. |

"Every textual form" covers all of these:
- IPv4 with or without leading zeros (`192.0.2.10`, `192.000.002.010`);
- IPv6 in upper or lower case, with or without leading zeros and `::`;
- IPv4-mapped IPv6 in dotted or hex form (`::ffff:192.0.2.10`, `::ffff:c000:20a`);
- addresses in brackets, with a port or with a zone;
- addresses whose colons or dots are percent-encoded as `%3A` or `%2E`.

A property test checks this over thousands of generated events: no form of the original address may appear in any output field.

Other text is not changed. Version numbers that look like addresses, such as `Chrome/131.0.0.0`, stay as they are, unless they are the client's own address.

### Prefix modes

| Mode | `client_prefix` | `client_prefix_key` | Use |
|---|---|---|---|
| `keep` (default) | Truncated to /24 or /48 | Not set | Rules can see which network traffic comes from, and suggested blocks can name a network. |
| `hash` | Not set | Token of the /24 or /48 | Rules can still group clients by network, but the network is not named. |
| `drop` | Not set | Not set | No network information at all. |

## Tokens

A token is `h1:` followed by 32 hex digits. The digits are the first 16 bytes (128 bits) of an HMAC-SHA256 ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104), February 1997, updated by RFC 6151) with these parts:
- the key is the installation's key;
- the message is a domain name (`ip`, `prefix` or `name`), a zero byte, and the binary address, prefix or lower-cased name.

The domain keeps the three kinds of token apart. IPv4-mapped IPv6 addresses are hashed as IPv4, so every form of an address gives the same token. `h1` is the token version: if the method changes, the prefix changes too, so old and new tokens are never compared.

## The key

The key file holds the key in hex on one line.

- **If the file does not exist,** Headgate creates it with 32 random bytes from `crypto/rand` and mode 0600. An existing file is never overwritten.
- **On Linux and macOS,** a key file that group or others can read or write is refused. Fix it with `chmod 600 headgate.key`.
- **On Windows,** this check is not made. Windows controls file access with access control lists (ACLs), and Go's file mode bits do not reflect them: they report the same mode whatever the ACL allows. A check on those bits would either refuse every file or none. On Windows, protect the key file with its ACL, so that only the account that runs Headgate can read it.

Treat the key like the raw addresses themselves. Anyone with the key can recompute the token of any address. There are only about 4.3 billion IPv4 addresses, so it takes little time to compute them all and turn tokens back into addresses.

- **Changing the key** gives every client a new token. Tokens made with the old key can no longer be linked to new ones.
- **Losing the key** does no harm to the data already written. New tokens will just not match old ones.
- **Several installations** should each have their own key, unless you want their tokens to match.

## What tokens protect against

- **Reading addresses.** Someone who reads stored or shared events sees tokens, not addresses.
- **Computing tokens without the key.** Someone who does not have the key cannot compute the token of a known address, so they cannot check whether that address appears.
- **Matching across installations.** Two installations with different keys give different tokens for the same address.

## What tokens do not protect against

- **Linking requests.** The same address always gets the same token under one key. A token follows one client through all its requests, which is what rules need, and so it shows that client's behavior over time.
- **Anyone who has the key.** See above.
- **Other fields.** User agents, request times, paths with account or record numbers, and referrers can identify a person, alone or together. Headgate does not remove them. It removes only the client's own address from text fields, and addresses used as a referrer's host. Other addresses written in a user agent or a path stay as they are.
- **The kept prefix.** In `keep` mode the network is visible. A /24 or /48 can belong to one household or one small organization.
- **Rare tokens.** A client that sends few requests at a distinctive time can still be singled out by someone who knows when they visited.

## Tokens are still personal data

A token is computed from an IP address, and whoever holds the key can link it back to that address. In the terms of the EU General Data Protection Regulation (Regulation (EU) 2016/679, [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj), OJ L 119, 4 May 2016; checked 2026-12-15):
- this is pseudonymisation (Article 4(5));
- pseudonymised data that can be attributed to a person with additional information is still information about an identifiable person (Recital 26).

Health-care organizations should handle anonymized events the way they handle other protected health information, unless their privacy and compliance staff decide otherwise. Headgate does not make that decision for them.

## Limits

- A key file over 1 KiB is refused, and so is a key shorter than 32 bytes or a file that is not a regular file.
- Query parameter names on the keep list may not be empty or contain `&` or `=`.
- When a field holds the address with percent-encoded colons or dots, the field is written back decoded, with the address replaced by its token.
