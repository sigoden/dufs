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

Confirmed security issues will be fixed in a subsequent release. However, *dufs* does not maintain
a formal vulnerability disclosure or numbering process: we do not request or assign CVE/GHSA
identifiers, do not publish numbered GitHub Security Advisories, and do not provide an advisory or
disclosure timeline. Please understand that a report may be handled and fixed without a numbered
public record.

## Access Control and Symbolic Links

A symlink's target is restricted only when the target path itself or one of its ancestors has an
explicit permission rule: if it does, the stricter of the requested path's permission and the
target's rule applies, and the target's subtree rules are honored for recursive operations;
otherwise the requested path's permission applies to the target itself. Unresolvable targets, such
as link loops, are denied.
Out-of-root targets have no path rules and are governed by `--external-symlinks` (not served without
it) plus the requested path's permission; see [Out of Scope](#out-of-scope-expected-behavior-and-deployment-risks).

Because an unconfigured target inherits the requested path's permission, configure an explicit rule
on a target (or an ancestor such as `/private`) to keep it read-only or unreachable through links:

```text
-a 'alice:pass@/home/alice:rw,/shared/team:ro'
```

With access rules configured, `MOVE` refuses to relocate a symlink (or a directory containing one)
to another directory, and refuses to move any directory containing a symlink even within the same
directory. Both `MOVE` and `DELETE` are rejected when the subtree actually affected by the operation
contains a stricter rule. Deleting a final symlink entry affects only the link, so stricter rules in
its target's subtree do not block the unlink (stricter rules under the link paths still do, as
described below). Removing the link entry itself remains allowed unless the effective permission
for the link's request path, or for the canonical link path when reached through a symlinked parent,
denies the write. When the link resolves to a directory, a stricter descendant rule under either of
those link paths also blocks removal or same-directory rename. A link that resolves to a file has no
descendants, so descendant rules under its path do not block unlinking the link entry itself.
Removing a link entry does not require read or write access to the target, although an unresolvable
target is still denied as above. A same-directory rename of a symlink is allowed only when its
in-root target has no stricter descendant, and is authorized as a write against the requested path,
the canonical link item path when reached through a symlinked parent (including stricter descendant
rules when the link resolves to a directory), and, for in-root targets, the resolved target. All
entry points follow these rules, including `MOVE`/`COPY` destinations, `?zip` archives, search
results, and listings, which resolve entries and hide or downgrade inaccessible ones; the anonymous
`PROPFIND` behavior described below is the exception.

*Dufs* recognizes an alias of an existing directory entry by its directory-entry identity
(device/inode on Unix, volume/file index on Windows). It does not predict whether names that do not
exist yet will later alias on the backing filesystem; see "Filesystem name aliasing" in Out of Scope.

## Out of Scope: Expected Behavior and Deployment Risks

The items below are expected behavior, **not vulnerabilities**. They are documented here because
each can still cause an incident if the deployment ignores it.

### Unauthenticated WebDAV requests list protected directories

When anonymous access (including an index-only anonymous rule on an ancestor) reaches a directory,
an unauthenticated `PROPFIND` lists all otherwise listable entries in it, including protected ones.
If the requested path itself requires authentication and no anonymous rule reaches it, the request
is rejected with `401`. Listing protected entries is required because WebDAV clients send no
`Authorization` until challenged with `401`; hiding entries would leave them with only the public
directory and no way to reach protected ones. Listing a name grants no permission of its own:
access to each entry still follows its path rules, and protected entries still return `401`/`403`
without credentials.

**How to avoid:** Do not treat directory names as secrets; enable `--auth` for sensitive content and
isolate the service at the network layer.

### CORS delegates access to every origin

`--enable-cors` is an explicit opt-in that lets every origin call the API; there is no origin
allowlist. Responses carry `Access-Control-Allow-Origin: *` and explicit lists of allowed methods,
allowed request headers (including `Authorization`), and exposed response headers, so any web page
can list, download, upload, or delete content that is anonymously accessible, or accessible with
credentials the page already has, when the corresponding global permissions are enabled.
*Dufs* does not send `Access-Control-Allow-Credentials` and does not reflect the request origin, so
browser-managed credentials (`credentials: "include"`) are rejected. Cross-origin clients must send
an `Authorization` header directly with credentials they already know. This is the flag's purpose,
not a bypass of the server's permissions.

**How to avoid:** Enable it only when cross-origin access is needed; use `--auth` for sensitive
content, do not enable it on a local-only unauthenticated writable instance, and limit network
exposure.

### XSS from files served by dufs

Files are served inline with their natural content type, including HTML/SVG/XML, so a malicious file
executes script on *dufs*'s origin. This is not handled because *dufs* exists to serve the stored
files, and forcing active content to download broke opening HTML files from the web UI and was
reverted.

**How to avoid:** Do not host untrusted content. Isolate *dufs* on its own origin.

### Filesystem name aliasing

Path rules match names configured in *dufs* and, for existing entries, their directory-entry
identity; *dufs* does not emulate the backing filesystem's name-equivalence rules. Depending on the
filesystem, mount options, kernel, or server, different spellings can address the same entry:

- case-insensitive lookup (FAT, NTFS, default Windows/macOS volumes, SMB/CIFS servers);
- Unicode normalization (NFC/NFD, HFS+/APFS) and full case folding;
- ext4/f2fs `casefold` (`NFDICF`, which also removes Default_Ignorable_Code_Point characters such as
  U+200B or U+00AD); Unicode versions and behavior differ between kernels and filesystems;
- server-side folding in network or shared filesystems.

On Windows, *dufs* rejects NTFS alternate data stream syntax (`:`), names with trailing dots or
spaces or other invalid components, and existing 8.3 short-name aliases instead of resolving them.

For a name that does not exist yet there is no directory entry identity to compare, so *dufs*
matches only the exact configured spelling and inherits the parent permission. If a stricter rule
names a not-yet-existing path on a folding filesystem, a client may be able to create or write that
path through an alias while receiving the parent's permission; once the entry exists, later requests
are matched by directory-entry identity. Likewise, two rule spellings that alias on the filesystem
may not be caught by configuration validation. These are deployment limits, not bypasses that
*dufs* attempts to enumerate and model.

**How to avoid:** Create protected entries before exposing the service, or tighten parent-directory
or directory-level rules so ancestors never grant more than children. Do not rely on differently
spelled rule names for the same entry, avoid case-folded or normalization-folding mounts for
per-file rules, and treat rules as matching directory-entry names, not arbitrary lookup aliases.

### Local filesystem aliases, mounts, and races

Path authorization works with names in the served root and their canonical targets. It cannot
protect against another directory entry or namespace view created with local privileges:

- A hard link is a second directory entry for an existing file, and canonicalization does not merge
  the two paths. Identity matching recognizes aliases of configured sibling names in the same
  directory, but not hard links placed elsewhere in the tree.
- A bind or duplicate mount can expose the same tree at a second path without `canonicalize`
  revealing it; macOS firmlinks and some volume, container, or overlay layouts have the same effect.

Creating these arrangements requires local filesystem or mount privileges, which *dufs* does not
provide over HTTP.

The same boundary applies to time-of-check/time-of-use races: authorization resolves a path, then
the handler opens, creates, renames, or removes it, so another local process can replace a component
in between. Concurrent HTTP writers can participate in the same races; upload overwrite
preconditions and PATCH offset checks are best-effort under the current lock-free design. Closing
that window requires per-component resolution with OS primitives such as `openat2(RESOLVE_BENEATH)`,
not rechecking a pathname; *dufs* does not currently attempt to provide that guarantee.

**How to avoid:** Limit who can independently modify the served tree. Treat local write or mount
access, including writable network or shared mounts, as equivalent to *dufs*-granted permissions,
not an account trust boundary; do not assume path rules protect content whose backing filesystem
can change independently.

### Symbolic link DAGs in archive and search walks

Directory archives (`?zip`) and search (`?q=`) follow symbolic links while walking the tree:
in-root targets are always followed, and out-of-root targets are followed when
`--external-symlinks` is enabled. The walk does not deduplicate directories by filesystem
identity, archive generation has no entry or byte budget, and search limits are disabled by
default. A directory graph in which multiple symlink paths reach the same subtree therefore
visits, reads, compresses, and returns that content once per path. A layered DAG can amplify one
request exponentially in CPU, disk I/O, memory, and response size.

Creating or modifying symlinks requires local filesystem access; *dufs* cannot create them over
HTTP, so the layout must already exist in the served tree. This is accepted as a trade-off to keep
walking through symlinked directories and returning every alias path, rather than silently dropping
duplicate subtrees.

**How to avoid:** Do not enable `--allow-archive` or `--allow-search` on trees that untrusted local
users or processes can modify, and do not ship symlink DAGs in served trees. Use `--hidden` to
exclude known symlink-heavy directories, configure `search-max-entries`, `search-max-results`, and
`search-timeout` for search, and apply authentication or network-level throttling to archive and
search endpoints.

### Trusted assets and error page

The `--assets` directory is trusted configuration served before authentication: files reachable
under it can be returned without credentials. The built-in health check endpoint
(`__dufs__/health`) is also served before authentication and returns only a fixed status JSON. The
optional error page is an administrator-selected file configured with the `error-page`
configuration key or automatically via `404.html` inside the `--assets` directory. Missing paths
that reach the error handler after request authentication return this file without checking the
file itself against the request's path rules; it is not a request-selected path, and pointing it at
a sensitive file is a configuration error, not path traversal.

**How to avoid:** Keep `--assets` writable only by trusted build or administration processes, and do
not place links to sensitive files in it. Point `error-page` or `--assets/404.html` at a dedicated
non-sensitive file.

### Authentication protocol and credential-handling limits

Digest authentication implements only legacy MD5 Digest; *dufs* does not support SHA-256 Digest or
algorithm negotiation. It does not track nonce counts, so a captured `Authorization` header can be
replayed against the same method and request target until the nonce expires
(`digest-auth-timeout`, one hour by default); `qop=auth` also does not authenticate the request
body. A `$6$` password-hash account cannot verify Digest, so when any account uses one *dufs*
advertises only Basic authentication; without TLS, the password is then sent in clear text. There
is no login rate limiting or account lockout. Plaintext passwords and the share-token signing
secret (`--set tokengen-secret=...`, `DUFS_SET`, or `set:` in the configuration file) can leak
through process command lines, process environments, or configuration file permissions. Digest
nonce signing uses a dedicated secret (`--set nonce-secret=...`, `DUFS_SET`, or `set:` in the
configuration file), random per process when omitted; a weak configured secret can be guessed
offline from an unauthenticated challenge. Reusing a nonce
secret across environments lets a matching captured `Authorization` header be replayed there until
the nonce expires.

**How to avoid:** Put TLS in front of *dufs* and use strong, random, long passwords; keep
`digest-auth-timeout` short; add network-level throttling or access controls; avoid plaintext
passwords and signing secrets on the command line; use a long random nonce secret per environment;
protect configuration files; and restrict process visibility.

### `--external-symlinks`

`--external-symlinks` is off by default and allows requests to follow links outside the served root.
External targets have no path rules, so an account with write access along the request path can read
and write them within the permissions of the *dufs* process.

**How to avoid:** Enable `--external-symlinks` only when this broader access is intended.
