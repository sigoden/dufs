# Security Policy

## Supported Versions

The latest release of *dufs* is supported. The fixes for any security issues found will be included
in the next release.


## Reporting a Vulnerability

Please [use *dufs*'s security advisory reporting tool provided by
GitHub](https://github.com/sigoden/dufs/security/advisories/new) to report security issues.

We strive to fix security issues as quickly as possible. Across the industry, often the developers'
slowness in developing and releasing a fix is the biggest delay in the process; we take pride in
minimizing this delay as much as we practically can. We encourage you to also minimize the delay
between when you find an issue and when you contact us. You do not need to convince us to take your
report seriously. You don't need to create a PoC or a patch if that would slow down your reporting.
You don't need an elaborate write-up. A short, informal note about the issue is good. We can always
communicate later to fill in any details we need after that first note is shared with us.


## Access Control and Symbolic Links

Authorization checks both the requested path and its canonical target, and the stricter result wins:
a symlink never grants access its target lacks. Unresolvable targets, such as link loops, are denied.
Out-of-root targets have no path rules and are governed by `--external-symlinks` (not served without it)
plus the requested path's permission.

To grant write access to shared content, grant it on the target path explicitly; a link inside a
`:rw` directory does not inherit write access to its target:

```
-a 'alice:pass@/home/alice:rw,/shared/team:rw'
```

With access rules configured, `MOVE` refuses to relocate a symlink (or a directory containing one)
to another directory, and refuses to move a directory containing a symlink even within the same
directory. Both `MOVE` and `DELETE` are rejected when the resolved subtree contains a stricter rule.
Removing the link entry itself remains allowed, and a same-directory rename of a symlink is allowed
only when its in-root target has no stricter descendant. A same-directory rename is authorized as a
write against the requested path and, for in-root targets, the resolved target.
All entry points follow these rules, including `MOVE`/`COPY` destinations, `?zip` archives, search
results, and listings, which resolve entries and hide or downgrade inaccessible ones.

Dufs recognizes an alias of an already existing directory entry by comparing directory-entry
identity (device/inode on Unix, volume/file index on Windows). It does not predict whether names
that do not exist yet will later alias on the backing filesystem; see "Filesystem name aliasing"
in Out of Scope.


## Out of Scope

The following are expected behavior, not vulnerabilities.

### Unauthenticated WebDAV requests list protected directories

An unauthenticated `PROPFIND` lists directory entries, including protected ones. This is required by
WebDAV clients that send no `Authorization` header until challenged with a `401`; hiding the entries
would leave them seeing only the public directory, with no way to reach protected ones. Listing a
name grants no access — reads and writes still return `401`/`403` without credentials.

### CORS delegates access to every origin

`--enable-cors` is an explicit opt-in that lets every origin call the API. Responses carry
`Access-Control-Allow-Origin: *`, wildcard methods and exposed headers, and allow `Authorization`, so
any web page can list, download, upload, or delete content whenever the corresponding global
permissions are enabled. *Dufs* uses HTTP Basic/Digest rather than cookies, so a page can only act
with credentials it already knows. There is no origin allowlist: the flag always applies to every
origin. This is the purpose of the flag, not a bypass of the server's permissions.

Enabling it exposes the API to any website. Use `--auth` for sensitive content, and avoid the flag
on an unauthenticated writable instance that is only meant to be reached locally.

### XSS from files served by dufs

Files are served inline with their natural content type, including HTML/SVG/XML, so a malicious file
executes script on *dufs*'s origin. This is not handled because *dufs* exists to serve the files it
stores: forcing this active content to download broke opening HTML files from the web UI and was
reverted. Operators are responsible for not hosting untrusted content and for isolating *dufs* on
its own origin.

### Filesystem name aliasing

Path rules are evaluated against the names configured in *dufs* and, for entries that already exist,
their directory-entry identity. Dufs does not try to emulate the name-equivalence rules of the
backing filesystem. Depending on the filesystem, mount options, kernel, or server, different
spellings can address the same entry:

- case-insensitive lookup (FAT, NTFS, default Windows/macOS volumes, SMB/CIFS servers);
- Unicode normalization (NFC/NFD, HFS+/APFS) and full case folding;
- ext4/f2fs `casefold` (`NFDICF`, which also removes Default_Ignorable_Code_Point characters such as
  U+200B or U+00AD); Unicode versions and behavior differ between kernels and filesystems;
- Windows 8.3 short names, trailing dots or spaces, and NTFS alternate data streams;
- server-side folding in network or shared filesystems.

For a name that does not exist yet there is no directory entry identity to compare, so *dufs*
matches only the exact configured spelling and inherits the parent permission. If a stricter rule
names a not-yet-existing path on a folding filesystem, a client may be able to create or access the
same object through an alias while receiving the parent's permission. Likewise, two rule spellings
that alias on the filesystem may not be caught by configuration validation. These are deployment
limits, not bypasses that *dufs* attempts to enumerate and model.

Create protected entries before exposing the service, or put restrictive rules on parent
directories / directory-level rules so the ancestor does not grant more than the child. Do not rely
on differently spelled rule names for the same entry, and avoid case-folded or normalization-folding
mounts for data whose access depends on per-file rules. Treat the configured rules as matching
directory-entry names, not arbitrary filesystem lookup aliases.

### Local filesystem aliases, mounts, and races

Path authorization works with names in the served root and their canonical targets. It cannot
protect against another directory entry or namespace view created with local privileges:

- A hard link is a second directory entry for an existing file, and canonicalization does not merge
  the two paths.
- A bind mount or duplicate mount can place the same filesystem tree at a second path without
  `canonicalize` revealing the relationship. macOS firmlinks and some volume, container, or
  overlay layouts can have the same effect.

Creating these arrangements requires local filesystem or mount privileges, which *dufs* does not
provide over HTTP. Treat local write or mount access to a served tree as equivalent to the
permissions *dufs* grants through that path, not as a trust boundary between accounts. This includes
writable network or shared mounts; do not assume path rules protect content whose backing filesystem
can be changed independently.

The same boundary applies to time-of-check/time-of-use races. Authorization resolves a path and then
the handler opens, creates, renames, or removes it. Another local process can replace a component in
between. Closing that window requires opening and resolving each component with OS-specific
primitives such as `openat2(RESOLVE_BENEATH)`, rather than rechecking a pathname. *Dufs* does not
currently attempt to provide that guarantee.

### Trusted assets and error pages

The `--assets` directory is trusted configuration and is served before authentication. Keep it
writable only by trusted build or administration processes, and do not place links to sensitive files
in it: files reachable under the assets directory can be returned without credentials.

`--error-page` likewise names a file selected by the administrator and is returned without
authentication for missing paths. It is not a request-selected path, and pointing it at a sensitive
file is a configuration error rather than a path traversal.

### Share tokens for hashed-password accounts

Share-token signing keys are derived from the stored password string. For a hashed account, anyone
who learns the `$6$` hash can derive the key and mint valid tokens without knowing the password.
These tokens are `GET`-only and still limited by the account's path ACL, but they can read every
accessible file and can be given a long expiry. Basic authentication is unaffected: the hash is
still not accepted as a password. Treat the stored hash as sensitive as the account's read
credential, and rotate the password if it may have leaked.

### Share tokens in URLs

Share tokens are carried in the query string. The complete URL, including the token, can be recorded
in *dufs*'s own access log as well as browser history, copied links, `Referer` headers, reverse
proxies, and other intermediaries. Use short expirations and TLS, restrict access to logs, and avoid
sharing complete URLs outside trusted systems.

### Authentication deployment limits

Digest authentication uses MD5 because the protocol requires it. Prefer TLS and strong, random
passwords. When an account uses a `$6$` password hash, *dufs* cannot verify Digest credentials and
switches authentication to Basic; without TLS, the password is then sent in clear text.

There is no login rate limiting or account lockout. Exposed instances should use long passwords and
network-level throttling or access controls. Plaintext passwords passed on the command line or in a
configuration file can also be exposed through process listings or file permissions.

`--external-symlinks` allows requests to follow links outside the served root. Targets outside the
root have no path rules, so an account with write access along the request path can read and write
those external targets within the permissions of the *dufs* process. Enable it only when this broader
access is intended.
