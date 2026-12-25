# Changelog

All notable changes to this project will be documented in this file.

## [0.49.0] - 2026-12-25

### Features

- Accept explicit offset ranges at EOF for PATCH ([#831](https://github.com/sigoden/dufs/issues/831))
- Reject PUT requests with Content-Range ([#834](https://github.com/sigoden/dufs/issues/834))
- Sign digest nonces with configurable secret ([#838](https://github.com/sigoden/dufs/issues/838))
- Move tokengen-secret and nonce-secret into set ([#839](https://github.com/sigoden/dufs/issues/839))

### Bug Fixes

- Only sandbox SVG iframes in file view ([#835](https://github.com/sigoden/dufs/issues/835))
- Remove digest nonce replay tracking ([#837](https://github.com/sigoden/dufs/issues/837))
- Reject empty path items in auth rules ([#840](https://github.com/sigoden/dufs/issues/840))
- Reject invalid Overwrite values and self COPY/MOVE ([#841](https://github.com/sigoden/dufs/issues/841))
- Allow case-only MOVE renames ([#845](https://github.com/sigoden/dufs/issues/845))
- Handle symlink entries correctly for MOVE, COPY, DELETE, and MKCOL ([#846](https://github.com/sigoden/dufs/issues/846))
- Preserve new file creation under upload-only mode ([#847](https://github.com/sigoden/dufs/issues/847))
- Reject new file editor for unusable paths ([#848](https://github.com/sigoden/dufs/issues/848))
- Reject moving a symlink onto its target ([#850](https://github.com/sigoden/dufs/issues/850))
- Fix upload retry, file move, and search/editor edge cases ([#851](https://github.com/sigoden/dufs/issues/851))
- Correct WebDAV, Digest auth, and upload edge cases ([#854](https://github.com/sigoden/dufs/issues/854))
- Stop symlink moves from overwriting files with loops ([#856](https://github.com/sigoden/dufs/issues/856))
- Treat directory symlinks as directories on MOVE conflict ([#857](https://github.com/sigoden/dufs/issues/857))
- Report destination entry type separately on MOVE conflicts ([#858](https://github.com/sigoden/dufs/issues/858))
- Use PROPFIND to check file existence before creating ([#859](https://github.com/sigoden/dufs/issues/859))
- Handle COPY, MOVE, and MKCOL path edge cases ([#860](https://github.com/sigoden/dufs/issues/860))
- Resolve symlink aliases in MOVE self-containment check ([#864](https://github.com/sigoden/dufs/issues/864))
- Preserve resumable uploads when resume check fails transiently ([#865](https://github.com/sigoden/dufs/issues/865))

### Refactor

- Reorder CLI help and document share tokens ([#833](https://github.com/sigoden/dufs/issues/833))
- Prevent port probe sockets leaking into child processes on macOS ([#844](https://github.com/sigoden/dufs/issues/844))
- Share filesystem path and identity helpers ([#849](https://github.com/sigoden/dufs/issues/849))
- Address regressions introduced in d18234a ([#853](https://github.com/sigoden/dufs/issues/853))
- Omit Content-Length for dynamic HEAD directory responses ([#861](https://github.com/sigoden/dufs/issues/861))

## [0.48.0] - 2026-12-22

### Features

- Return machine-readable error codes in API responses ([#771](https://github.com/sigoden/dufs/issues/771))
- Expose per-entry permissions in directory listings ([#772](https://github.com/sigoden/dufs/issues/772))
- Support conditional request headers in WebDAV methods ([#783](https://github.com/sigoden/dufs/issues/783))
- Expose strong file etags in PROPFIND and JSON ([#784](https://github.com/sigoden/dufs/issues/784))
- Support advanced settings via --set ([#808](https://github.com/sigoden/dufs/issues/808))
- Rename --allow-symlink to --external-symlinks ([#809](https://github.com/sigoden/dufs/issues/809))
- Derive share token signing key from a dedicated secret ([#810](https://github.com/sigoden/dufs/issues/810))
- Harden single-file serving and file responses ([#812](https://github.com/sigoden/dufs/issues/812))
- Add optional search limits and request-bound cancellation ([#820](https://github.com/sigoden/dufs/issues/820))
- Limit connections and add header timeouts ([#821](https://github.com/sigoden/dufs/issues/821))

### Bug Fixes

- Prevent blank page when using Cloudflare Rocket Loader ([#766](https://github.com/sigoden/dufs/issues/766))
- Bind digest auth to request target and reject nonce replays ([#768](https://github.com/sigoden/dufs/issues/768))
- Refresh expired digest nonces with stale=true ([#769](https://github.com/sigoden/dufs/issues/769))
- Deny recursive delete/move of dirs containing restricted paths ([#770](https://github.com/sigoden/dufs/issues/770))
- Reject PROPFIND Depth: infinity with DAV:propfind-finite-depth ([#775](https://github.com/sigoden/dufs/issues/775))
- Enforce index.html permissions in render modes ([#776](https://github.com/sigoden/dufs/issues/776))
- Honour Overwrite header on WebDAV MOVE ([#779](https://github.com/sigoden/dufs/issues/779))
- Serve whole file for suffix range longer than the file ([#785](https://github.com/sigoden/dufs/issues/785))
- Preserve cache headers in 304 responses ([#786](https://github.com/sigoden/dufs/issues/786))
- Close symlink ACL bypasses in path authorization ([#787](https://github.com/sigoden/dufs/issues/787))
- Make CORS response spec-compliant ([#788](https://github.com/sigoden/dufs/issues/788))
- Don't panic on mtimes outside the HTTP date range ([#802](https://github.com/sigoden/dufs/issues/802))
- Accept share tokens for HEAD requests ([#797](https://github.com/sigoden/dufs/issues/797))
- Drain unread HTTP/1.1 request bodies to preserve keep-alive ([#804](https://github.com/sigoden/dufs/issues/804))
- Allow outgoing drag when upload dropzone is enabled ([#801](https://github.com/sigoden/dufs/issues/801))
- Stream ZIP archives instead of collecting all entries first ([#805](https://github.com/sigoden/dufs/issues/805))
- Reject MOVE into destination with restricted descendant ([#806](https://github.com/sigoden/dufs/issues/806))
- Reject Windows NTFS stream and short-name paths ([#807](https://github.com/sigoden/dufs/issues/807))
- Perform handshakes outside the accept loop ([#811](https://github.com/sigoden/dufs/issues/811))
- Create destinations atomically without delete permission ([#813](https://github.com/sigoden/dufs/issues/813))
- Enforce exact filesystem entry identity for auth and archives ([#815](https://github.com/sigoden/dufs/issues/815))
- Harden symlink, alias, and digest checks ([#817](https://github.com/sigoden/dufs/issues/817))
- Tighten WebDAV destination, listing, and token authorization ([#818](https://github.com/sigoden/dufs/issues/818))
- Drain unread bodies before closing connections ([#825](https://github.com/sigoden/dufs/issues/825))
- Return 207 for PROPPATCH on existing directories ([#826](https://github.com/sigoden/dufs/issues/826))
- Escape user-controlled values in logs ([#827](https://github.com/sigoden/dufs/issues/827))
- Reject an auth rule that has no password separator ([#828](https://github.com/sigoden/dufs/issues/828))

### Refactor

- Skip IPv6 bind checks when unavailable ([#773](https://github.com/sigoden/dufs/issues/773))
- Align file action buttons for read-only entries ([#816](https://github.com/sigoden/dufs/issues/816))
- Update SECURITY.md ([#819](https://github.com/sigoden/dufs/issues/819))
- Replace unmaintained chrono with jiff ([#822](https://github.com/sigoden/dufs/issues/822))

## [0.47.0] - 2026-10-17

### Features

- Conditionally include default IPv6 addr ([#721](https://github.com/sigoden/dufs/issues/721))
- Webui better uploaders ([#749](https://github.com/sigoden/dufs/issues/749))
- Support HEAD requests for embedded assets and health check ([#750](https://github.com/sigoden/dufs/issues/750))
- Render placeholders in custom 404 page ([#752](https://github.com/sigoden/dufs/issues/752))
- Preserve directory entries and metadata when zipping a directory ([#760](https://github.com/sigoden/dufs/issues/760))

### Bug Fixes

- Liblzma dynamic linking issues on MacOS ([#712](https://github.com/sigoden/dufs/issues/712))
- Guard_root_contained walks up to existing ancestor for non-existent paths ([#716](https://github.com/sigoden/dufs/issues/716))
- Return response after forbid status ([#722](https://github.com/sigoden/dufs/issues/722))
- Require path separator boundary when stripping --path-prefix ([#725](https://github.com/sigoden/dufs/issues/725))
- Clamp range last-pos to EOF per RFC 9110 ([#738](https://github.com/sigoden/dufs/issues/738))
- Keep directories grouped on top when sorting in descending order ([#732](https://github.com/sigoden/dufs/issues/732))
- Enhance security ([#753](https://github.com/sigoden/dufs/issues/753))
- Close path ACL bypass via filesystem name aliases ([#754](https://github.com/sigoden/dufs/issues/754))
- Serve HTML/SVG/XML files inline again ([#759](https://github.com/sigoden/dufs/issues/759))
- Bind unix socket address only once ([#761](https://github.com/sigoden/dufs/issues/761))
- Don't set SO_REUSEADDR on Windows ([#762](https://github.com/sigoden/dufs/issues/762))
- Eliminate panics that could abort the server ([#764](https://github.com/sigoden/dufs/issues/764))

### Refactor

- Handle unspecified ip addrs in check_addrs ([#708](https://github.com/sigoden/dufs/issues/708))
- Webui add css color variables ([#710](https://github.com/sigoden/dufs/issues/710))
- Replace async-zip with async-deflate-zip ([#720](https://github.com/sigoden/dufs/issues/720))
- Upgrade async-deflate-zip to v0.2.0 ([#723](https://github.com/sigoden/dufs/issues/723))
- Improve server port selection ([#748](https://github.com/sigoden/dufs/issues/748))
- Send title-case HTTP/1 response header names ([#751](https://github.com/sigoden/dufs/issues/751))
- Reduce release binary size ([#763](https://github.com/sigoden/dufs/issues/763))

## [0.46.0] - 2026-05-07

### Features

- Add option --allow-hash to allow/disallow file hashing ([#657](https://github.com/sigoden/dufs/issues/657))
- Support `?json` on file path ([#686](https://github.com/sigoden/dufs/issues/686))
- Support customizable 404 page ([#688](https://github.com/sigoden/dufs/issues/688))
- Enhance log format ([#692](https://github.com/sigoden/dufs/issues/692))
- Webui confirm on exit while uploading ([#693](https://github.com/sigoden/dufs/issues/693))
- Skip directory walking in HEAD requests ([#701](https://github.com/sigoden/dufs/issues/701))

### Bug Fixes

- Some search results missing due to broken symlinks ([#665](https://github.com/sigoden/dufs/issues/665))
- Escape filename in ?simple output ([#669](https://github.com/sigoden/dufs/issues/669))
- Ensure symlink inside serve root ([#670](https://github.com/sigoden/dufs/issues/670))
- Tweak auth logic ([#689](https://github.com/sigoden/dufs/issues/689))
- Http range underflow ([#690](https://github.com/sigoden/dufs/issues/690))
- Escape control chars in logged URI and headers ([#691](https://github.com/sigoden/dufs/issues/691))
- Webui safari bug uploadspeed ([#695](https://github.com/sigoden/dufs/issues/695))

### Refactor

- Update deps ([#655](https://github.com/sigoden/dufs/issues/655))
- Improve UI button titles ([#656](https://github.com/sigoden/dufs/issues/656))
- Webui file size format ([#698](https://github.com/sigoden/dufs/issues/698))

## [0.45.0] - 2025-09-03

### Bug Fixes

- Perms on `dufs -A -a @/:ro` ([#619](https://github.com/sigoden/dufs/issues/619))
- Login btn does not work for readonly anonymous ([#620](https://github.com/sigoden/dufs/issues/620))
- Verify token length ([#627](https://github.com/sigoden/dufs/issues/627))

### Features

- Make dir urls inherit `?noscript` params ([#614](https://github.com/sigoden/dufs/issues/614))
- Log decoded uri ([#615](https://github.com/sigoden/dufs/issues/615))

## [0.44.0] - 2025-08-02

### Bug Fixes

- No authentication check if no auth users ([#497](https://github.com/sigoden/dufs/issues/497))
- Webui can't handle hash property of URL well ([#515](https://github.com/sigoden/dufs/issues/515))
- Incorrect dir size due to hidden files ([#529](https://github.com/sigoden/dufs/issues/529))
- Webui formatDirSize ([#568](https://github.com/sigoden/dufs/issues/568))
- Follow symlinks when searching/archiving ([#572](https://github.com/sigoden/dufs/issues/572))
- Incorrect separator for zip archives under windows ([#577](https://github.com/sigoden/dufs/issues/577))
- Unexpected public auth asking for login info ([#583](https://github.com/sigoden/dufs/issues/583))

### Features

- Higher perm auth path shadows lower one ([#521](https://github.com/sigoden/dufs/issues/521))
- Add cache-control:no-cache while sending file and index ([#528](https://github.com/sigoden/dufs/issues/528))
- Support multipart ranges ([#535](https://github.com/sigoden/dufs/issues/535))
- Limit sub directory item counting ([#556](https://github.com/sigoden/dufs/issues/556))
- Tolerate the absence of mtime ([#559](https://github.com/sigoden/dufs/issues/559))
- Support noscript fallback ([#602](https://github.com/sigoden/dufs/issues/602))
- Support  downloading via token auth ([#603](https://github.com/sigoden/dufs/issues/603))

### Refactor

- Change description for `--allow-archive` ([#511](https://github.com/sigoden/dufs/issues/511))
- Removes clippy warnings ([#601](https://github.com/sigoden/dufs/issues/601))
- Update deps ([#604](https://github.com/sigoden/dufs/issues/604))
- Fix typos ([#605](https://github.com/sigoden/dufs/issues/605))

## [0.43.0] - 2024-11-04

### Bug Fixes

- Auth failed if password contains `:` ([#449](https://github.com/sigoden/dufs/issues/449))
- Resolve speed bottleneck in 10G network ([#451](https://github.com/sigoden/dufs/issues/451))

### Features

- Webui displays subdirectory items ([#457](https://github.com/sigoden/dufs/issues/457))
- Support binding abstract unix socket ([#468](https://github.com/sigoden/dufs/issues/468))
- Provide healthcheck API ([#474](https://github.com/sigoden/dufs/issues/474))

### Refactor

- Do not show size for Dir ([#447](https://github.com/sigoden/dufs/issues/447))

## [0.42.0] - 2024-09-01

### Bug Fixes

- Garbled characters caused by atob ([#422](https://github.com/sigoden/dufs/issues/422))
- Webui unexpected save-btn when file is non-editable ([#429](https://github.com/sigoden/dufs/issues/429))
- Login succeeded but popup `Forbidden` ([#437](https://github.com/sigoden/dufs/issues/437))

### Features

- Implements remaining http cache conditionalss ([#407](https://github.com/sigoden/dufs/issues/407))
- Base64 index-data to avoid misencoding ([#421](https://github.com/sigoden/dufs/issues/421))
- Webui support logout ([#439](https://github.com/sigoden/dufs/issues/439))

### Refactor

- No inline scripts in HTML ([#391](https://github.com/sigoden/dufs/issues/391))
- Return 400 for propfind request when depth is neither 0 nor 1 ([#403](https://github.com/sigoden/dufs/issues/403))
- Remove sabredav-partialupdate from DAV res header ([#415](https://github.com/sigoden/dufs/issues/415))
- Date formatting in cache tests ([#428](https://github.com/sigoden/dufs/issues/428))
- Some query params work as flag and must not accept a value ([#431](https://github.com/sigoden/dufs/issues/431))
- Improve logout at asserts/index.js ([#440](https://github.com/sigoden/dufs/issues/440))
- Make logout works on safari ([#442](https://github.com/sigoden/dufs/issues/442))

## [0.41.0] - 2024-05-22

### Bug Fixes

- Timestamp format of getlastmodified in dav xml ([#366](https://github.com/sigoden/dufs/issues/366))
- Strange issue that occurs only on Microsoft WebDAV ([#382](https://github.com/sigoden/dufs/issues/382))
- Head div overlap main contents when wrap ([#386](https://github.com/sigoden/dufs/issues/386))

### Features

- Tls handshake timeout ([#368](https://github.com/sigoden/dufs/issues/368))
- Add api to get the hash of a file ([#375](https://github.com/sigoden/dufs/issues/375))
- Add log-file option ([#383](https://github.com/sigoden/dufs/issues/383))

### Refactor

- Digest_auth related tests ([#372](https://github.com/sigoden/dufs/issues/372))
- Add fixed-width numerals to date and size on file list page ([#378](https://github.com/sigoden/dufs/issues/378))

## [0.40.0] - 2024-02-13

### Bug Fixes

- Guard req and destination path ([#359](https://github.com/sigoden/dufs/issues/359))

### Features

- Revert supporting for forbidden permission ([#352](https://github.com/sigoden/dufs/issues/352))

### Refactor

- Do not try to bind ipv6 if no ipv6 ([#348](https://github.com/sigoden/dufs/issues/348))
- Improve invalid auth ([#356](https://github.com/sigoden/dufs/issues/356))
- Improve resolve_path and handle_assets, abandon guard_path ([#360](https://github.com/sigoden/dufs/issues/360))

## [0.39.0] - 2024-01-11

### Bug Fixes

- Upload more than 100 files in directory ([#317](https://github.com/sigoden/dufs/issues/317))
- Auth precedence ([#325](https://github.com/sigoden/dufs/issues/325))
- Serve files with names containing newline char ([#328](https://github.com/sigoden/dufs/issues/328))
- Corrupted zip when downloading large folders ([#337](https://github.com/sigoden/dufs/issues/337))

### Features

- Empty search `?q=` list all paths ([#311](https://github.com/sigoden/dufs/issues/311))
- Add `--compress` option ([#319](https://github.com/sigoden/dufs/issues/319))
- Upgrade to hyper 1.0 ([#321](https://github.com/sigoden/dufs/issues/321))
- Auth supports forbidden permissions ([#329](https://github.com/sigoden/dufs/issues/329))
- Supports resumable uploads ([#343](https://github.com/sigoden/dufs/issues/343))

### Refactor

- Change the format of www-authenticate ([#312](https://github.com/sigoden/dufs/issues/312))
- Change the value name of `--config` ([#313](https://github.com/sigoden/dufs/issues/313))
- Optimize http range parsing and handling ([#323](https://github.com/sigoden/dufs/issues/323))
- Propfind with auth no need to list all ([#344](https://github.com/sigoden/dufs/issues/344))

## [0.38.0] - 2023-11-28

### Bug Fixes

- Unable to start if config file omit bind/port fields ([#294](https://github.com/sigoden/dufs/issues/294))

### Features

- Password can contain `:` `@` `|` ([#297](https://github.com/sigoden/dufs/issues/297))
- Deprecate the use of `|` to separate auth rules ([#298](https://github.com/sigoden/dufs/issues/298))
- More flexible config values ([#299](https://github.com/sigoden/dufs/issues/299))
- Ui supports view file ([#301](https://github.com/sigoden/dufs/issues/301))

### Refactor

- Take improvements from the edge browser ([#289](https://github.com/sigoden/dufs/issues/289))
- Ui change the cursor for upload-btn to a pointer ([#291](https://github.com/sigoden/dufs/issues/291))
- Ui improve uploading progress ([#296](https://github.com/sigoden/dufs/issues/296))

## [0.37.1] - 2023-11-08

### Bug Fixes

- Use DUFS_CONFIG to specify the config file path ([#286](https://github.com/sigoden/dufs/issues/286)

## [0.37.0] - 2023-11-08

### Bug Fixes

- Sort path ignore case ([#264](https://github.com/sigoden/dufs/issues/264))
- Ui show user-name next to the user-icon ([#278](https://github.com/sigoden/dufs/issues/278))
- Auto delete half-uploaded files ([#280](https://github.com/sigoden/dufs/issues/280))

### Features

- Deprecate `--auth-method`,  as both options are available ([#279](https://github.com/sigoden/dufs/issues/279))
- Support config file with `--config` option ([#281](https://github.com/sigoden/dufs/issues/281))
- Support hashed password ([#283](https://github.com/sigoden/dufs/issues/283))

### Refactor

- Remove one clone on `assets_prefix` ([#270](https://github.com/sigoden/dufs/issues/270))
- Optimize tests
- Improve code quality ([#282](https://github.com/sigoden/dufs/issues/282))

## [0.36.0] - 2023-08-24

### Bug Fixes

- Ui readonly if no write perm ([#258](https://github.com/sigoden/dufs/issues/258))

### Testing

- Remove dependency on native tls ([#255](https://github.com/sigoden/dufs/issues/255))

## [0.35.0] - 2023-08-14

### Bug Fixes

- Search should ignore entry path ([#235](https://github.com/sigoden/dufs/issues/235))
- Typo __ASSERTS_PREFIX__ ([#252](https://github.com/sigoden/dufs/issues/252))

### Features

- Sort by type first, then sort by name/mtime/size ([#241](https://github.com/sigoden/dufs/issues/241))

## [0.34.2] - 2023-06-05

### Bug Fixes

- Ui refresh page after login ([#230](https://github.com/sigoden/dufs/issues/230))
- Webdav only see public folder even logging in ([#231](https://github.com/sigoden/dufs/issues/231))

## [0.34.1] - 2023-06-02

### Bug Fixes

- Auth logic ([#224](https://github.com/sigoden/dufs/issues/224))
- Allow all cors headers and methods ([#225](https://github.com/sigoden/dufs/issues/225))

### Refactor

- Ui checkAuth ([#226](https://github.com/sigoden/dufs/issues/226))

## [0.34.0] - 2023-06-01

### Bug Fixes

- URL-encoded filename when downloading in safari ([#203](https://github.com/sigoden/dufs/issues/203))
- Ui path table show move action ([#219](https://github.com/sigoden/dufs/issues/219))
- Ui set default max uploading to 1 ([#220](https://github.com/sigoden/dufs/issues/220))

### Features

- Webui editing support multiple encodings ([#197](https://github.com/sigoden/dufs/issues/197))
- Add timestamp metadata to generated zip file ([#204](https://github.com/sigoden/dufs/issues/204))
- Show precise file size with decimal ([#210](https://github.com/sigoden/dufs/issues/210))
- [**breaking**] New auth ([#218](https://github.com/sigoden/dufs/issues/218))

### Refactor

- Cli positional rename root => SERVE_PATH([#215](https://github.com/sigoden/dufs/issues/215))

## [0.33.0] - 2023-03-17

### Bug Fixes

- Cors allow-request-header add content-type ([#184](https://github.com/sigoden/dufs/issues/184))
- Hidden don't works on some files ([#188](https://github.com/sigoden/dufs/issues/188))
- Basic auth sometimes does not work ([#194](https://github.com/sigoden/dufs/issues/194))

### Features

- Guess plain text encoding then set content-type charset ([#186](https://github.com/sigoden/dufs/issues/186))

### Refactor

- Improve error handle ([#195](https://github.com/sigoden/dufs/issues/195))

## [0.32.0] - 2023-02-22

### Bug Fixes

- Set the STOPSIGNAL to SIGINT for Dockerfile
- Remove Method::Options auth check ([#168](https://github.com/sigoden/dufs/issues/168))
- Clear search input also clear query ([#178](https://github.com/sigoden/dufs/issues/178))

### Features

- [**breaking**] Add option --allow-archive ([#152](https://github.com/sigoden/dufs/issues/152))
- Use env var for args ([#170](https://github.com/sigoden/dufs/issues/170))
- Hiding only directories instead of files ([#175](https://github.com/sigoden/dufs/issues/175))
- API to search and list directories ([#177](https://github.com/sigoden/dufs/issues/177))
- Support edit files ([#179](https://github.com/sigoden/dufs/issues/179))
- Support new file ([#180](https://github.com/sigoden/dufs/issues/180))
- Ui improves the login experience ([#182](https://github.com/sigoden/dufs/issues/182))

## [0.31.0] - 2022-11-11

### Bug Fixes

- Auth not works with --path-prefix ([#138](https://github.com/sigoden/dufs/issues/138))
- Don't search on empty query string ([#140](https://github.com/sigoden/dufs/issues/140))
- Status code for MKCOL on existing resource ([#142](https://github.com/sigoden/dufs/issues/142))
- Panic on PROPFIND // ([#144](https://github.com/sigoden/dufs/issues/144))

### Features

- Support unix sockets ([#145](https://github.com/sigoden/dufs/issues/145))

## [0.30.0] - 2022-09-09

### Bug Fixes

- Hide path by ext name ([#126](https://github.com/sigoden/dufs/issues/126))

### Features

- Support sort by name, mtime, size ([#128](https://github.com/sigoden/dufs/issues/128))
- Add --assets options to override assets ([#134](https://github.com/sigoden/dufs/issues/134))

## [0.29.0] - 2022-08-03

### Bug Fixes

- Table row hover highlighting in dark mode ([#122](https://github.com/sigoden/dufs/issues/122))

### Features

- Support ecdsa tls cert ([#119](https://github.com/sigoden/dufs/issues/119))

## [0.28.0] - 2022-08-01

### Bug Fixes

- File path contains special characters ([#114](https://github.com/sigoden/dufs/issues/114))

### Features

- Add table row hover ([#115](https://github.com/sigoden/dufs/issues/115))
- Support customize http log format ([#116](https://github.com/sigoden/dufs/issues/116))

## [0.27.0] - 2022-07-25

### Features

- Improve hidden to support glob ([#108](https://github.com/sigoden/dufs/issues/108))
- Adjust digest auth timeout to 1day ([#110](https://github.com/sigoden/dufs/issues/110))

## [0.26.0] - 2022-07-11

### Bug Fixes

- Cors headers ([#100](https://github.com/sigoden/dufs/issues/100))

### Features

- Make --path-prefix works on serving single file ([#102](https://github.com/sigoden/dufs/issues/102))

## [0.25.0] - 2022-07-06

### Features

- Ui supports creating folder ([#91](https://github.com/sigoden/dufs/issues/91))
- Ui supports move folder/file to new path ([#92](https://github.com/sigoden/dufs/issues/92))
- Check permission on move/copy destination ([#93](https://github.com/sigoden/dufs/issues/93))
- Add completions ([#97](https://github.com/sigoden/dufs/issues/97))
- Limit the number of concurrent uploads ([#98](https://github.com/sigoden/dufs/issues/98))

## [0.24.0] - 2022-07-02

### Bug Fixes

- Unexpected stack overflow when searching a lot ([#87](https://github.com/sigoden/dufs/issues/87))

### Features

- Allow search with --render-try-index ([#88](https://github.com/sigoden/dufs/issues/88))

## [0.23.1] - 2022-06-30

### Bug Fixes

- Safari layout and compatibility ([#83](https://github.com/sigoden/dufs/issues/83))
- Permissions of unzipped files ([#84](https://github.com/sigoden/dufs/issues/84))

## [0.23.0] - 2022-06-29

### Features

- Use feature to conditional support tls ([#77](https://github.com/sigoden/dufs/issues/77))

### Ci

- Support more platforms ([#76](https://github.com/sigoden/dufs/issues/76))

## [0.22.0] - 2022-06-26

### Features

- Support hiding folders with --hidden ([#73](https://github.com/sigoden/dufs/issues/73))

## [0.21.0] - 2022-06-23

### Bug Fixes

- Escape name contains html escape code ([#65](https://github.com/sigoden/dufs/issues/65))

### Features

- Use custom logger with timestamp in rfc3339 ([#67](https://github.com/sigoden/dufs/issues/67))

### Refactor

- Split css/js from index.html ([#68](https://github.com/sigoden/dufs/issues/68))

## [0.20.0] - 2022-06-20

### Bug Fixes

- DecodeURI searching string ([#61](https://github.com/sigoden/dufs/issues/61))

### Features

- Added basic auth ([#60](https://github.com/sigoden/dufs/issues/60))
- Add option --allow-search ([#62](https://github.com/sigoden/dufs/issues/62))

## [0.19.0] - 2022-06-19

### Features

- [**breaking**] Path level access control ([#52](https://github.com/sigoden/dufs/issues/52))
- Serve single file ([#54](https://github.com/sigoden/dufs/issues/54))
- Ui hidden root dirname ([#58](https://github.com/sigoden/dufs/issues/58))
- Reactive webpage ([#51](https://github.com/sigoden/dufs/issues/51))
- [**breaking**] Rename to dufs ([#59](https://github.com/sigoden/dufs/issues/59))

### Refactor

- [**breaking**] Rename --cors to --enable-cors ([#57](https://github.com/sigoden/dufs/issues/57))

## [0.18.0] - 2022-06-18

### Features

- Add option --render-try-index ([#47](https://github.com/sigoden/dufs/issues/47))
- Add slash to end of dir href

## [0.17.1] - 2022-06-16

### Bug Fixes

- Range request ([#44](https://github.com/sigoden/dufs/issues/44))

## [0.17.0] - 2022-06-15

### Bug Fixes

- Webdav propfind dir with slash ([#42](https://github.com/sigoden/dufs/issues/42))

### Features

- Listen both ipv4 and ipv6 by default ([#40](https://github.com/sigoden/dufs/issues/40))

### Refactor

- Trivial changes ([#41](https://github.com/sigoden/dufs/issues/41))

## [0.16.0] - 2022-06-12

### Features

- Implement head method ([#33](https://github.com/sigoden/dufs/issues/33))
- Display upload speed and time left ([#34](https://github.com/sigoden/dufs/issues/34))
- Support tls-key in pkcs#8 format ([#35](https://github.com/sigoden/dufs/issues/35))
- Options method return status 200

### Testing

- Add integration tests ([#36](https://github.com/sigoden/dufs/issues/36))

## [0.15.1] - 2022-06-11

### Bug Fixes

- Cannot upload ([#32](https://github.com/sigoden/dufs/issues/32))

## [0.15.0] - 2022-06-10

### Bug Fixes

- Encode webdav href as uri ([#28](https://github.com/sigoden/dufs/issues/28))
- Query dir param

### Features

- Add basic dark theme ([#29](https://github.com/sigoden/dufs/issues/29))
- Add empty state placeholder to page([#30](https://github.com/sigoden/dufs/issues/30))

## [0.14.0] - 2022-06-07

### Bug Fixes

- Send index page with content-type ([#26](https://github.com/sigoden/dufs/issues/26))

### Features

- Support ipv6 ([#25](https://github.com/sigoden/dufs/issues/25))
- Add favicon ([#27](https://github.com/sigoden/dufs/issues/27))

## [0.13.2] - 2022-06-06

### Bug Fixes

- Filename xml escaping
- Escape path-prefix/url-prefix different

## [0.13.1] - 2022-06-05

### Bug Fixes

- Escape filename ([#21](https://github.com/sigoden/dufs/issues/21))

### Refactor

- Use logger ([#22](https://github.com/sigoden/dufs/issues/22))

## [0.13.0] - 2022-06-05

### Bug Fixes

- Ctrl+c not exit sometimes

### Features

- Implement more webdav methods ([#13](https://github.com/sigoden/dufs/issues/13))
- Use digest auth ([#14](https://github.com/sigoden/dufs/issues/14))
- Add webdav proppatch handler ([#18](https://github.com/sigoden/dufs/issues/18))

## [0.12.1] - 2022-06-04

### Features

- Support webdav ([#10](https://github.com/sigoden/dufs/issues/10))
- Remove unzip uploaded feature ([#11](https://github.com/sigoden/dufs/issues/11))

## [0.11.0] - 2022-06-03

### Features

- Support gracefully shutdown server
- Listen 0.0.0.0 by default

## [0.10.1] - 2022-06-02

### Bug Fixes

- Panic when bind already used port

## [0.10.0] - 2022-06-02

### Bug Fixes

- Remove unzip file even failed to unzip
- Rename --no-auth-read to --no-auth-access
- Broken ui

### Documentation

- Refactor readme

### Features

- Change auth logic/options
- Improve ui

### Refactor

- Small improvement

## [0.9.0] - 2022-06-02

### Documentation

- Improve readme

### Features

- Support path prefix
- List all ifaces when listening 0.0.0.0
- Support tls

## [0.8.0] - 2022-06-01

### Bug Fixes

- Some typos
- Caught 500 if no permission to access dir

### Features

- Cli add allow-symlink option
- Add some headers to res
- Support render-index/render-spa

## [0.7.0] - 2022-05-31

### Bug Fixes

- Downloaded zip file has no.zip ext in firefox
- Unzip override existed file in uploadonly mode
- Miss file 500
- Not found dir when allow_upload is false

### Features

- Drag and drop uploads, upload folder

## [0.6.0] - 2022-05-31

### Features

- Delete confirm
- Distinct upload and delete operation
- Support range requests

### Refactor

- Improve code quality

## [0.5.0] - 2022-05-30

### Features

- Add mime and cache headers to response
- Add no-auth-read options
- Unzip zip file when unload

## [0.4.0] - 2022-05-29

### Features

- Replace --static option to --no-edit
- Add cors

## [0.3.0] - 2022-05-29

### Documentation

- Update readme demo png

### Features

- Automatically create dir while uploading
- Support searching

### Refactor

- Handler zip

### Styling

- Optimize css

## [0.2.1] - 2022-05-28

### Bug Fixes

- Cannot upload in root
- Optimize download zip

### Documentation

- Improve readme

### Features

- Aware RUST_LOG

## [0.2.0] - 2022-05-28

### Documentation

- Update demo png
- Improve readme

### Features

- Add logger
- Download folder as zip file

## [0.1.0] - 2022-05-26

### Bug Fixes

- Caught server error when symlink broken

### Documentation

- Improve readme
- Update readme

### Features

- Add basic auth and readonly mode
- Support delete operation
- Remove parent path

### Styling

- Cargo fmt
- Update index page

### Build

- Remove dev deps

### Ci

- Init ci

<!-- generated by git-cliff -->
