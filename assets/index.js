/**
 * @typedef {object} PathItem
 * @property {"Dir"|"SymlinkDir"|"File"|"SymlinkFile"} path_type
 * @property {string} name
 * @property {number} mtime
 * @property {number} size
 * @property {string|null} etag
 * @property {boolean} allow_upload
 * @property {boolean} allow_delete
 * @property {boolean} readonly_descendant
 */

/**
 * @typedef {object} DATA
 * @property {string} href
 * @property {string} uri_prefix
 * @property {"Index" | "Edit" | "View" | "New"} kind
 * @property {PathItem[]} paths
 * @property {boolean} allow_upload
 * @property {boolean} allow_delete
 * @property {boolean} allow_search
 * @property {boolean} allow_archive
 * @property {boolean} auth
 * @property {string|null} user
 * @property {boolean} dir_exists
 * @property {boolean} editable
 * @property {boolean} [search_truncated]
 * @property {"max_results" | "max_entries" | "timeout"} [search_truncated_reason]
 */

var DUFS_MAX_UPLOADINGS = 1;

/**
 * @type {DATA} DATA
 */
var DATA;

/**
 * @type {string}
 */
var DIR_EMPTY_NOTE;

/**
 * @type {PARAMS}
 * @typedef {object} PARAMS
 * @property {string} q
 * @property {string} sort
 * @property {string} order
 */
const PARAMS = Object.fromEntries(new URLSearchParams(window.location.search).entries());

const IFRAME_FORMATS = [
  ".pdf",
  ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg",
  ".mp4", ".mov", ".avi", ".wmv", ".flv", ".webm",
  ".mp3", ".ogg", ".wav", ".m4a",
];

// Formats that can execute scripts and therefore must be sandboxed
const IFRAME_SANDBOX_FORMATS = [".svg"];

const MAX_SUBPATHS_COUNT = 1000;

const ICONS = {
  dir: `<svg height="16" viewBox="0 0 14 16" width="14"><path fill-rule="evenodd" d="M13 4H7V3c0-.66-.31-1-1-1H1c-.55 0-1 .45-1 1v10c0 .55.45 1 1 1h12c.55 0 1-.45 1-1V5c0-.55-.45-1-1-1zM6 4H1V3h5v1z"></path></svg>`,
  symlinkFile: `<svg height="16" viewBox="0 0 12 16" width="12"><path fill-rule="evenodd" d="M8.5 1H1c-.55 0-1 .45-1 1v12c0 .55.45 1 1 1h10c.55 0 1-.45 1-1V4.5L8.5 1zM11 14H1V2h7l3 3v9zM6 4.5l4 3-4 3v-2c-.98-.02-1.84.22-2.55.7-.71.48-1.19 1.25-1.45 2.3.02-1.64.39-2.88 1.13-3.73.73-.84 1.69-1.27 2.88-1.27v-2H6z"></path></svg>`,
  symlinkDir: `<svg height="16" viewBox="0 0 14 16" width="14"><path fill-rule="evenodd" d="M13 4H7V3c0-.66-.31-1-1-1H1c-.55 0-1 .45-1 1v10c0 .55.45 1 1 1h12c.55 0 1-.45 1-1V5c0-.55-.45-1-1-1zM1 3h5v1H1V3zm6 9v-2c-.98-.02-1.84.22-2.55.7-.71.48-1.19 1.25-1.45 2.3.02-1.64.39-2.88 1.13-3.73C4.86 8.43 5.82 8 7.01 8V6l4 3-4 3H7z"></path></svg>`,
  file: `<svg height="16" viewBox="0 0 12 16" width="12"><path fill-rule="evenodd" d="M6 5H2V4h4v1zM2 8h7V7H2v1zm0 2h7V9H2v1zm0 2h7v-1H2v1zm10-7.5V14c0 .55-.45 1-1 1H1c-.55 0-1-.45-1-1V2c0-.55.45-1 1-1h7.5L12 4.5zM11 5L8 2H1v12h10V5z"></path></svg>`,
  download: `<svg width="16" height="16" viewBox="0 0 16 16"><path d="M.5 9.9a.5.5 0 0 1 .5.5v2.5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-2.5a.5.5 0 0 1 1 0v2.5a2 2 0 0 1-2 2H2a2 2 0 0 1-2-2v-2.5a.5.5 0 0 1 .5-.5z"/><path d="M7.646 11.854a.5.5 0 0 0 .708 0l3-3a.5.5 0 0 0-.708-.708L8.5 10.293V1.5a.5.5 0 0 0-1 0v8.793L5.354 8.146a.5.5 0 1 0-.708.708l3 3z"/></svg>`,
  move: `<svg width="16" height="16" viewBox="0 0 16 16"><path fill-rule="evenodd" d="M1.5 1.5A.5.5 0 0 0 1 2v4.8a2.5 2.5 0 0 0 2.5 2.5h9.793l-3.347 3.346a.5.5 0 0 0 .708.708l4.2-4.2a.5.5 0 0 0 0-.708l-4-4a.5.5 0 0 0-.708.708L13.293 8.3H3.5A1.5 1.5 0 0 1 2 6.8V2a.5.5 0 0 0-.5-.5z"/></svg>`,
  edit: `<svg width="16" height="16" viewBox="0 0 16 16"><path d="M12.146.146a.5.5 0 0 1 .708 0l3 3a.5.5 0 0 1 0 .708l-10 10a.5.5 0 0 1-.168.11l-5 2a.5.5 0 0 1-.65-.65l2-5a.5.5 0 0 1 .11-.168l10-10zM11.207 2.5 13.5 4.793 14.793 3.5 12.5 1.207 11.207 2.5zm1.586 3L10.5 3.207 4 9.707V10h.5a.5.5 0 0 1 .5.5v.5h.5a.5.5 0 0 1 .5.5v.5h.293l6.5-6.5zm-9.761 5.175-.106.106-1.528 3.821 3.821-1.528.106-.106A.5.5 0 0 1 5 12.5V12h-.5a.5.5 0 0 1-.5-.5V11h-.5a.5.5 0 0 1-.468-.325z"/></svg>`,
  delete: `<svg width="16" height="16" viewBox="0 0 16 16"><path d="M6.854 7.146a.5.5 0 1 0-.708.708L7.293 9l-1.147 1.146a.5.5 0 0 0 .708.708L8 9.707l1.146 1.147a.5.5 0 0 0 .708-.708L8.707 9l1.147-1.146a.5.5 0 0 0-.708-.708L8 8.293 6.854 7.146z"/><path d="M14 14V4.5L9.5 0H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2zM9.5 3A1.5 1.5 0 0 0 11 4.5h2V14a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1h5.5v2z"/></svg>`,
  view: `<svg width="16" height="16" viewBox="0 0 16 16"><path d="M4 0a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V2a2 2 0 0 0-2-2zm0 1h8a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V2a1 1 0 0 1 1-1"/></svg>`,
}

/**
 * @type {Map<number, Uploader>}
 */
const failUploaders = new Map();

/**
 * @type Element
 */
let $pathsTable;
/**
 * @type Element
 */
let $pathsTableHead;
/**
 * @type Element
 */
let $pathsTableBody;
/**
 * @type Element
 */
let $uploadersTable;
/**
 * @type Element
 */
let $emptyFolder;
/**
 * @type Element
 */
let $searchNotice;
/**
 * @type Element
 */
let $editor;
/**
 * @type Element
 */
let $loginBtn;
/**
 * @type Element
 */
let $logoutBtn;
/**
 * @type Element
 */
let $userName;

// manage unload event to prevent leaving with uploads in progress
const beforeUnloadHandler = (event) => {
  if (Uploader.queues.length > 0 || Uploader.runnings > 0) {
    event.preventDefault();
    event.returnValue = '';
    return ''; // for some browsers
  }
};

async function initialize() {
  const $indexData = document.getElementById('index-data');
  if (!$indexData) {
    alert("No data");
    return;
  }

  DATA = JSON.parse(decodeBase64($indexData.innerHTML));
  if (DATA.upload_concurrency) {
    DUFS_MAX_UPLOADINGS = DATA.upload_concurrency;
  }
  DIR_EMPTY_NOTE = PARAMS.q ? 'No results' : DATA.dir_exists ? 'Empty folder' : 'Folder will be created when a file is uploaded';

  await ready();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initialize, {
    once: true,
  });
} else {
  queueMicrotask(initialize);
}

async function ready() {
  $pathsTable = document.querySelector(".paths-table");
  $pathsTableHead = document.querySelector(".paths-table thead");
  $pathsTableBody = document.querySelector(".paths-table tbody");
  $uploadersTable = document.querySelector(".uploaders-table");
  $emptyFolder = document.querySelector(".empty-folder");
  $searchNotice = document.querySelector(".search-notice");
  $editor = document.querySelector(".editor");
  $loginBtn = document.querySelector(".login-btn");
  $logoutBtn = document.querySelector(".logout-btn");
  $userName = document.querySelector(".user-name");

  window.addEventListener('beforeunload', beforeUnloadHandler);

  addBreadcrumb(DATA.href, DATA.uri_prefix);

  if (DATA.kind === "Index") {
    document.title = `Index of ${DATA.href} - Dufs`;
    document.querySelector(".index-page").classList.remove("hidden");

    await setupIndexPage();
  } else if (DATA.kind === "Edit") {
    document.title = `Edit ${DATA.href} - Dufs`;
    document.querySelector(".editor-page").classList.remove("hidden");

    await setupEditorPage();
  } else if (DATA.kind === "View") {
    document.title = `View ${DATA.href} - Dufs`;
    document.querySelector(".editor-page").classList.remove("hidden");

    await setupEditorPage();
  } else if (DATA.kind === "New") {
    document.title = `New ${DATA.href} - Dufs`;
    document.querySelector(".editor-page").classList.remove("hidden");

    await setupEditorPage();
  }
}

class Uploader {
  /**
   *
   * @param {File} file
   * @param {string[]} pathParts
   */
  constructor(file, pathParts) {
    /**
     * @type Element
     */
    this.$status = null;
    /**
     * @type Element
     */
    this.$size = null;
    /**
     * @type Element
     */
    this.$percent = null;
    /**
     * @type Element
     */
    this.$speed = null;
    /**
     * @type Element
     */
    this.$eta = null;
    // speed ring buffer, mirrors curl's progress meter (6 records, one per
    // second, giving a 5-second window) so the displayed speed stays stable
    this.startTime = 0;
    this.speedRecords = 0;
    this.speedAmounts = [];
    this.speedTimes = [];
    this.currentSpeed = 0;
    this.uploadOffset = 0;
    this.uploadEtag = null;
    this.sentBytes = 0;
    this.resumable = false;
    this.probeOnDeleteDisabled = true;
    this.active = false;
    this.lastUptime = 0;
    this.name = [...pathParts, file.name].join("/");
    this.idx = Uploader.globalIdx++;
    this.file = file;
    this.url = newUrl(this.name);
  }

  upload() {
    const { idx, name, url } = this;
    const encodedName = encodedStr(name);
    $uploadersTable.insertAdjacentHTML("beforeend", `
  <tr id="upload${idx}" class="uploader">
    <td class="path cell-icon">
      ${getPathSvg()}
    </td>
    <td class="path cell-name">
      <a href="${url}">${encodedName}</a>
    </td>
    <td class="cell-status" id="uploadStatus${idx}"></td>
    <td class="cell-size" id="uploadSize${idx}"></td>
    <td class="cell-percent" id="uploadPercent${idx}"></td>
    <td class="cell-speed" id="uploadSpeed${idx}"></td>
    <td class="cell-eta" id="uploadEta${idx}"></td>
  </tr>`);
    $uploadersTable.classList.remove("hidden");
    $emptyFolder.classList.add("hidden");
    this.$status = document.getElementById(`uploadStatus${idx}`);
    this.$percent = document.getElementById(`uploadPercent${idx}`);
    this.$size = document.getElementById(`uploadSize${idx}`);
    this.$speed = document.getElementById(`uploadSpeed${idx}`);
    this.$eta = document.getElementById(`uploadEta${idx}`);
    this.$status.textContent = "-";
    this.$percent.textContent = formatPercent(0);
    this.$size.textContent = formatUploadSize(0, this.file.size);
    this.$status.addEventListener("click", e => {
      const nodeId = e.target.id;
      const matches = /^retry(\d+)$/.exec(nodeId);
      if (matches) {
        const id = parseInt(matches[1]);
        let uploader = failUploaders.get(id);
        if (uploader) uploader.retry();
      }
    });
    Uploader.queues.push(this);
    Uploader.runQueue();
  }

  ajax() {
    const { url } = this;

    this.sentBytes = 0;
    this.startTime = Date.now();
    this.lastUptime = this.startTime;
    this.speedRecords = 1;
    this.speedAmounts = [0];
    this.speedTimes = [0];
    this.currentSpeed = 0;
    this.$status.textContent = "↑";

    const ajax = new XMLHttpRequest();
    ajax.upload.addEventListener("progress", e => this.progress(e), false);
    ajax.addEventListener("readystatechange", () => {
      if (ajax.readyState === 4) {
        if (ajax.status >= 200 && ajax.status < 300) {
          this.complete();
        } else {
          if (ajax.status != 0) {
            const code = ajax.getResponseHeader("x-dufs-error-code");
            const hadData = this.sentBytes > 0 || this.uploadOffset > 0;
            const canResume =
              hadData &&
              (ajax.status === 408 ||
                ajax.status >= 500 ||
                (ajax.status === 412 && this.uploadOffset > 0));
            if (code === "upload-disabled") {
              this.fail("upload is disabled");
            } else if (code === "delete-disabled") {
              this.fail("overwriting is disabled", this.probeOnDeleteDisabled);
            } else if (code === "readonly-descendant") {
              this.fail("directory contains read-only entries");
            } else {
              this.fail(`${ajax.status} ${ajax.statusText}`, canResume);
            }
          }
        }
      }
    })
    ajax.addEventListener("error", () => {
      const canResume = this.sentBytes > 0 || this.uploadOffset > 0;
      this.fail("", canResume);
    }, false);
    ajax.addEventListener("abort", () => {
      const canResume = this.sentBytes > 0 || this.uploadOffset > 0;
      this.fail("", canResume);
    }, false);
    if (this.uploadOffset > 0) {
      ajax.open("PATCH", url);
      ajax.setRequestHeader("X-Update-Range", "append");
      if (this.uploadEtag) {
        ajax.setRequestHeader("If-Match", this.uploadEtag);
      }
      ajax.send(this.file.slice(this.uploadOffset));
    } else {
      ajax.open("PUT", url);
      ajax.send(this.file);
      // setTimeout(() => ajax.abort(), 3000);
    }
  }

  async retry() {
    this.$status.innerHTML = `<span title="Retrying">…</span>`;
    if (this.resumable) {
      let point;
      try {
        point = await this.findResumePoint();
      } catch {
        // Transient verification failure: keep resumable state so the next
        // retry probes again instead of issuing a full PUT.
        this.$status.innerHTML = `<span title="Resume check failed">✗</span><span class="retry-btn" id="retry${this.idx}" title="Retry">↻</span>`;
        failUploaders.set(this.idx, this);
        return;
      }
      if (point) {
        this.uploadOffset = point.offset;
        this.uploadEtag = point.etag;
      } else {
        // A full PUT after a failed resume check may still hit delete-disabled;
        // don't re-arm probing for a file we already verified doesn't match.
        this.probeOnDeleteDisabled = false;
        this.resumable = false;
        this.uploadOffset = 0;
        this.uploadEtag = null;
      }
    } else {
      this.uploadOffset = 0;
      this.uploadEtag = null;
    }
    failUploaders.delete(this.idx);
    Uploader.queues.push(this);
    Uploader.runQueue();
  }

  async findResumePoint() {
    const { url } = this;
    const res = await fetch(url, {
      method: "HEAD",
    });
    if (res.status === 404) return null;
    if (res.status !== 200) {
      throw new Error(`Resume check HEAD failed with status ${res.status}`);
    }
    const etag = res.headers.get("etag");
    const remoteSize = Number.parseInt(res.headers.get("content-length") ?? "", 10);
    if (
      !etag ||
      !Number.isSafeInteger(remoteSize) ||
      remoteSize <= 0 ||
      remoteSize > this.file.size
    ) {
      return null;
    }
    const rangeRes = await fetch(url, {
      headers: {
        Range: `bytes=0-${remoteSize - 1}`,
        "If-Range": etag,
      },
    });
    if (
      rangeRes.status === 408 ||
      rangeRes.status === 429 ||
      rangeRes.status >= 500
    ) {
      try {
        await rangeRes.body?.cancel();
      } catch {
        // The body may already be closed or otherwise uncancellable.
      }
      throw new Error(`Resume check range failed with status ${rangeRes.status}`);
    }
    const rangeEtag = rangeRes.headers.get("etag");
    const contentRange = rangeRes.headers.get("content-range");
    if (
      rangeRes.status !== 206 ||
      !rangeEtag ||
      rangeEtag !== etag ||
      !contentRange ||
      contentRange.trim() !== `bytes 0-${remoteSize - 1}/${remoteSize}`
    ) {
      try {
        await rangeRes.body?.cancel();
      } catch {
        // The body may already be closed or otherwise uncancellable.
      }
      return null;
    }
    const reader = rangeRes.body?.getReader();
    if (!reader) return null;
    let offset = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        if (offset + value.length > remoteSize) {
          await reader.cancel();
          return null;
        }
        const local = new Uint8Array(
          await this.file.slice(offset, offset + value.length).arrayBuffer(),
        );
        if (local.length !== value.length) {
          await reader.cancel();
          return null;
        }
        for (let i = 0; i < value.length; i++) {
          if (local[i] !== value[i]) {
            await reader.cancel();
            return null;
          }
        }
        offset += value.length;
      }
    } catch (err) {
      await reader.cancel().catch(() => {});
      throw err;
    }
    if (offset !== remoteSize) return null;
    return {
      offset: remoteSize,
      etag: rangeEtag,
    };
  }

  progress(event) {
    this.sentBytes = Math.max(this.sentBytes, event.loaded);
    const now = Date.now();
    this.calcSpeed(now - this.startTime, event.loaded);
    if (now - this.lastUptime < 300) return; // throttle update for safari
    this.lastUptime = now;
    const uploadedSize = this.uploadOffset + event.loaded;
    const [speedValue, speedUnit] = formatFileSize(this.currentSpeed);
    this.$status.textContent = "↑";
    this.$percent.textContent = formatPercent((uploadedSize / this.file.size) * 100);
    this.$size.textContent = formatUploadSize(uploadedSize, this.file.size);
    this.$speed.textContent = `${speedValue} ${speedUnit}/s`;
    this.$eta.textContent = formatDuration(this.currentSpeed > 0 ? (event.total - event.loaded) / this.currentSpeed : Infinity);
  }

  /**
   * Update the smoothed speed using curl's progress meter algorithm: keep a
   * 6-record ring buffer (one record per second, a 5-second window), add a
   * record at most once per second, and average over the buffered window.
   * @param {number} elapsed milliseconds since the transfer started
   * @param {number} amount bytes transferred so far
   */
  calcSpeed(elapsed, amount) {
    const records = 6;
    const iNext = this.speedRecords % records;
    let iLatest = iNext > 0 ? iNext - 1 : records - 1;
    if (elapsed - this.speedTimes[iLatest] < 1000) return;
    this.speedRecords++;
    iLatest = iNext;
    this.speedAmounts[iLatest] = amount;
    this.speedTimes[iLatest] = elapsed;
    const iOldest = this.speedRecords < records ? 0 : (iLatest + 1) % records;
    const duration = this.speedTimes[iLatest] - this.speedTimes[iOldest];
    const delta = this.speedAmounts[iLatest] - this.speedAmounts[iOldest];
    this.currentSpeed = duration > 0 ? delta / duration * 1000 : 0;
  }

  complete() {
    if (!this.active) return;
    this.$status.textContent = "✓";
    this.$percent.textContent = formatPercent(100);
    this.$size.textContent = formatUploadSize(this.file.size, this.file.size);
    this.$speed.textContent = "";
    this.$eta.textContent = "";
    this.uploadOffset = 0;
    this.uploadEtag = null;
    this.resumable = false;
    failUploaders.delete(this.idx);
    this.finish();
  }

  fail(reason = "", resumable = false) {
    if (!this.active) return;
    this.resumable = resumable;
    this.$status.innerHTML = `<span title="${reason}">✗</span><span class="retry-btn" id="retry${this.idx}" title="Retry">↻</span>`;
    this.$speed.textContent = "";
    this.$eta.textContent = "";
    failUploaders.set(this.idx, this);
    this.finish();
  }

  finish() {
    if (!this.active) return;
    this.active = false;
    Uploader.runnings--;
    Uploader.runQueue();
  }
}

Uploader.globalIdx = 0;

Uploader.runnings = 0;

Uploader.auth = false;

/**
 * @type Uploader[]
 */
Uploader.queues = [];


Uploader.runQueue = async () => {
  if (Uploader.runnings >= DUFS_MAX_UPLOADINGS) return;
  if (Uploader.queues.length == 0) return;
  Uploader.runnings++;
  let uploader = Uploader.queues.shift();
  uploader.active = true;
  if (!Uploader.auth) {
    Uploader.auth = true;
    try {
      await checkAuth();
    } catch {
      Uploader.auth = false;
    }
  }
  uploader.ajax();
}

/**
 * Add breadcrumb
 * @param {string} href
 * @param {string} uri_prefix
 */
function addBreadcrumb(href, uri_prefix) {
  const $breadcrumb = document.querySelector(".breadcrumb");
  let parts = [];
  if (href === "/") {
    parts = [""];
  } else {
    parts = href.replace(/\/+$/, "").split("/");
  }
  const len = parts.length;
  let path = uri_prefix.endsWith("/") ? uri_prefix : uri_prefix + "/";
  for (let i = 0; i < len; i++) {
    const name = parts[i];
    if (i > 0) {
      path += encodeURIComponent(name);
    }
    const encodedName = encodedStr(name);
    if (i === 0) {
      $breadcrumb.insertAdjacentHTML("beforeend", `<a href="${path}" title="Root"><svg width="16" height="16" viewBox="0 0 16 16"><path d="M6.5 14.5v-3.505c0-.245.25-.495.5-.495h2c.25 0 .5.25.5.5v3.5a.5.5 0 0 0 .5.5h4a.5.5 0 0 0 .5-.5v-7a.5.5 0 0 0-.146-.354L13 5.793V2.5a.5.5 0 0 0-.5-.5h-1a.5.5 0 0 0-.5.5v1.293L8.354 1.146a.5.5 0 0 0-.708 0l-6 6A.5.5 0 0 0 1.5 7.5v7a.5.5 0 0 0 .5.5h4a.5.5 0 0 0 .5-.5z"/></svg></a>`);
    } else if (i === len - 1) {
      $breadcrumb.insertAdjacentHTML("beforeend", `<b>${encodedName}</b>`);
    } else {
      $breadcrumb.insertAdjacentHTML("beforeend", `<a href="${path}/">${encodedName}</a>`);
    }
    if (i !== len - 1) {
      if (i > 0) {
        path += "/";
      }
      $breadcrumb.insertAdjacentHTML("beforeend", `<span class="separator">/</span>`);
    }
  }
}

async function setupIndexPage() {
  if (DATA.allow_archive) {
    const $download = document.querySelector(".download");
    $download.href = baseUrl() + "?zip";
    $download.title = "Download folder as a .zip file";
    $download.classList.add("dlwt");
    $download.classList.remove("hidden");
  }

  if (DATA.allow_upload) {
    setupDropzone();
    setupUploadFile();
    setupNewFolder();
    setupNewFile();
  }

  if (DATA.auth) {
    await setupAuth();
  }

  if (DATA.allow_search) {
    setupSearch();
  }

  renderSearchNotice();
  renderPathsTableHead();
  renderPathsTableBody();

  if (DATA.user) {
    setupDownloadWithToken();
  }
}

/**
 * Show an explicit warning when a configured server search limit truncated
 * the result set.
 */
function renderSearchNotice() {
  if (!$searchNotice) return;
  if (!DATA.search_truncated) {
    $searchNotice.classList.add("hidden");
    return;
  }
  let message;
  switch (DATA.search_truncated_reason) {
    case "max_results":
      message = "Search results may be incomplete because the result limit was reached.";
      break;
    case "max_entries":
      message = "Search results may be incomplete because the directory traversal limit was reached.";
      break;
    case "timeout":
      message = "Search results may be incomplete because the search timed out.";
      break;
    default:
      message = "Search results may be incomplete because a server search limit was reached.";
      break;
  }
  $searchNotice.textContent = `${message} Narrow the query or adjust the server search limits.`;
  $searchNotice.classList.remove("hidden");
}

/**
 * Render path table thead
 */
function renderPathsTableHead() {
  const headerItems = [
    {
      name: "name",
      props: `colspan="2"`,
      text: "Name",
    },
    {
      name: "mtime",
      props: ``,
      text: "Last Modified",
    },
    {
      name: "size",
      props: ``,
      text: "Size",
    }
  ];
  const currentSort = PARAMS.sort || DATA.sort || "name";
  const currentOrder = PARAMS.order || DATA.order || "asc";
  $pathsTableHead.insertAdjacentHTML("beforeend", `
    <tr>
      ${headerItems.map(item => {
    let svg = `<svg width="12" height="12" viewBox="0 0 16 16"><path fill-rule="evenodd" d="M11.5 15a.5.5 0 0 0 .5-.5V2.707l3.146 3.147a.5.5 0 0 0 .708-.708l-4-4a.5.5 0 0 0-.708 0l-4 4a.5.5 0 1 0 .708.708L11 2.707V14.5a.5.5 0 0 0 .5.5zm-7-14a.5.5 0 0 1 .5.5v11.793l3.146-3.147a.5.5 0 0 1 .708.708l-4 4a.5.5 0 0 1-.708 0l-4-4a.5.5 0 0 1 .708-.708L4 13.293V1.5a.5.5 0 0 1 .5-.5z"/></svg>`;
    let order = "desc";
    if (currentSort === item.name) {
      if (currentOrder === "desc") {
        order = "asc";
        svg = `<svg width="12" height="12" viewBox="0 0 16 16"><path fill-rule="evenodd" d="M8 1a.5.5 0 0 1 .5.5v11.793l3.146-3.147a.5.5 0 0 1 .708.708l-4 4a.5.5 0 0 1-.708 0l-4-4a.5.5 0 0 1 .708-.708L7.5 13.293V1.5A.5.5 0 0 1 8 1z"/></svg>`
      } else {
        svg = `<svg width="12" height="12" viewBox="0 0 16 16"><path fill-rule="evenodd" d="M8 15a.5.5 0 0 0 .5-.5V2.707l3.146 3.147a.5.5 0 0 0 .708-.708l-4-4a.5.5 0 0 0-.708 0l-4 4a.5.5 0 1 0 .708.708L7.5 2.707V14.5a.5.5 0 0 0 .5.5z"/></svg>`
      }
    }
    const qs = new URLSearchParams({ ...PARAMS, order, sort: item.name }).toString();
    const icon = `<span>${svg}</span>`
    return `<th class="cell-${item.name}" ${item.props}><a href="?${qs}">${item.text}${icon}</a></th>`
  }).join("\n")}
      <th class="cell-actions">Actions</th>
    </tr>
  `);
}

/**
 * Render path table tbody
 */
function renderPathsTableBody() {
  if (DATA.paths && DATA.paths.length > 0) {
    const len = DATA.paths.length;
    if (len > 0) {
      $pathsTable.classList.remove("hidden");
    }
    // The Actions column and each row's action cell are always rendered.
    // `showMove` and `showDelete` only control whether the corresponding
    // buttons are generated: when false they are omitted (not disabled), while
    // generated buttons for rows without permission are rendered disabled.
    const showMove =
      (DATA.allow_upload && DATA.allow_delete) ||
      DATA.paths.some((p) => p?.allow_upload && p?.allow_delete);
    const showDelete =
      DATA.allow_delete || DATA.paths.some((p) => p?.allow_delete);
    for (let i = 0; i < len; i++) {
      addPath(DATA.paths[i], i, showMove, showDelete);
    }
  } else {
    $emptyFolder.textContent = DIR_EMPTY_NOTE;
    $emptyFolder.classList.remove("hidden");
  }
}

/**
 * Render an action button that the current account cannot use.
 * @param {string} icon
 * @param {string} title
 */
function disabledAction(icon, title) {
  return `<span class="action-btn disabled" title="${title}" aria-disabled="true">${icon}</span>`;
}

/**
 * Explain why an entry cannot be modified by the current account.
 * @param {PathItem} file
 * @param {"move" | "delete"} action
 */
function deniedReason(file, action) {
  if (file.readonly_descendant) {
    return "the directory contains read-only entries";
  }
  return "the entry is read-only";
}

/**
 * Add pathitem
 * @param {PathItem} file
 * @param {number} index
 * @param {boolean} showMove
 * @param {boolean} showDelete
 */
function addPath(file, index, showMove, showDelete) {
  const encodedName = encodedStr(file.name);
  let url = newUrl(file.name);
  let actionDelete = "";
  let actionDownload = "";
  let actionMove = "";
  let actionEditOrView = "";
  let isDir = file.path_type.endsWith("Dir");
  if (isDir) {
    url += "/";
    if (DATA.allow_archive) {
      actionDownload = `
      <div class="action-btn">
        <a class="dlwt" href="${url}?zip" title="Download folder as a .zip file" download>${ICONS.download}</a>
      </div>`;
    }
  } else {
    actionDownload = `
    <div class="action-btn" >
      <a class="dlwt" href="${url}" title="Download file" download>${ICONS.download}</a>
    </div>`;
  }
  const canMove = file.allow_upload && file.allow_delete;
  const canEdit = !isDir && canMove;
  if (showMove) {
    if (canMove) {
      actionMove = `<div onclick="movePath(${index})" class="action-btn" id="moveBtn${index}" title="Move & Rename">${ICONS.move}</div>`;
    } else {
      actionMove = disabledAction(ICONS.move, `Cannot move: ${deniedReason(file, "move")}`);
    }
  }
  if (showDelete) {
    if (file.allow_delete) {
      actionDelete = `
    <div onclick="deletePath(${index})" class="action-btn" id="deleteBtn${index}" title="Delete">${ICONS.delete}</div>`;
    } else {
      actionDelete = disabledAction(ICONS.delete, `Cannot delete: ${deniedReason(file, "delete")}`);
    }
  }
  if (!isDir) {
    if (canEdit) {
      actionEditOrView = `<a class="action-btn" title="Edit file" target="_blank" href="${url}?edit">${ICONS.edit}</a>`;
    } else {
      actionEditOrView = `<a class="action-btn" title="View file" target="_blank" href="${url}?view">${ICONS.view}</a>`;
    }
  }
  let actionCell = `
  <td class="cell-actions">
    ${actionDownload}
    ${actionMove}
    ${actionDelete}
    ${actionEditOrView}
  </td>`;

  let sizeDisplay = isDir ? formatDirSize(file.size) : formatFileSize(file.size).join(" ");

  $pathsTableBody.insertAdjacentHTML("beforeend", `
<tr id="addPath${index}">
  <td class="path cell-icon">
    ${getPathSvg(file.path_type)}
  </td>
  <td class="path cell-name">
    <a href="${url}" ${isDir ? "" : `target="_blank"`}>${encodedName}</a>
  </td>
  <td class="cell-mtime">${formatMtime(file.mtime)}</td>
  <td class="cell-size">${sizeDisplay}</td>
  ${actionCell}
</tr>`);
}

function setupDropzone() {
  ["dragover", "dragenter", "dragleave", "drop"].forEach(name => {
    document.addEventListener(name, e => {
      e.preventDefault();
      e.stopPropagation();
    });
  });
  document.addEventListener("drop", async e => {
    const items = e.dataTransfer?.items;
    if (!items?.length && !e.dataTransfer?.files?.length) return;
    const entries = [];
    if (items?.length && items[0].webkitGetAsEntry) {
      for (let i = 0; i < items.length; i++) {
        const entry = items[i].webkitGetAsEntry();
        if (entry) entries.push(entry);
      }
    }
    if (entries.length > 0) {
      addFileEntries(entries, []);
    } else {
      for (const file of e.dataTransfer.files) {
        new Uploader(file, []).upload();
      }
    }
  });
}

async function setupAuth() {
  if (DATA.user) {
    $logoutBtn.classList.remove("hidden");
    $logoutBtn.addEventListener("click", logout);
    $userName.textContent = DATA.user;
  } else {
    $loginBtn.classList.remove("hidden");
    $loginBtn.addEventListener("click", async () => {
      try {
        await checkAuth("login");
      } catch { }
      location.reload();
    });
  }
}

function setupDownloadWithToken() {
  document.querySelectorAll("a.dlwt").forEach(link => {
    link.addEventListener("click", async e => {
      e.preventDefault();
      try {
        const link = e.currentTarget || e.target;
        const originalHref = link.getAttribute("href");
        const tokengenUrl = new URL(originalHref);
        tokengenUrl.searchParams.set("tokengen", "");
        const res = await fetch(tokengenUrl);
        if (!res.ok) throw new Error("Failed to fetch token");
        const token = await res.text();
        const downloadUrl = new URL(originalHref);
        downloadUrl.searchParams.set("token", token);
        const tempA = document.createElement("a");
        tempA.href = downloadUrl.toString();
        tempA.download = "";
        document.body.appendChild(tempA);
        tempA.click();
        document.body.removeChild(tempA);
      } catch (err) {
        alert(`Failed to download, ${err.message}`);
      }
    });
  });
}

function setupSearch() {
  const $searchbar = document.querySelector(".searchbar");
  $searchbar.classList.remove("hidden");
  const submitSearch = () => {
    if ($searchbar.requestSubmit) {
      $searchbar.requestSubmit();
    } else {
      $searchbar.dispatchEvent(new Event("submit", { cancelable: true }));
    }
  };
  $searchbar.querySelector(".icon").addEventListener("click", submitSearch);
  $searchbar.addEventListener("submit", event => {
    event.preventDefault();
    const formData = new FormData($searchbar);
    const q = formData.get("q");
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (PARAMS.sort) params.set("sort", PARAMS.sort);
    if (PARAMS.order) params.set("order", PARAMS.order);
    const query = params.toString();
    location.href = query ? `${baseUrl()}?${query}` : baseUrl();
  });
  if (PARAMS.q) {
    document.getElementById('search').value = PARAMS.q;
  }
}

function setupUploadFile() {
  document.querySelector(".upload-file").classList.remove("hidden");
  document.getElementById("file").addEventListener("change", async e => {
    const files = e.target.files;
    for (let file of files) {
      new Uploader(file, []).upload();
    }
    e.target.value = "";
  });
}

function setupNewFolder() {
  const $newFolder = document.querySelector(".new-folder");
  $newFolder.classList.remove("hidden");
  $newFolder.addEventListener("click", () => {
    const name = prompt("Enter folder name");
    if (name) createFolder(name);
  });
}

function setupNewFile() {
  const $newFile = document.querySelector(".new-file");
  $newFile.classList.remove("hidden");
  $newFile.addEventListener("click", () => {
    const name = prompt("Enter file name");
    if (name) createFile(name);
  });
}

async function setupEditorPage() {
  const url = baseUrl();
  const isNew = DATA.kind == "New";
  const canSave =
    DATA.editable &&
    DATA.kind != "View" &&
    DATA.allow_upload &&
    (isNew || DATA.allow_delete);

  if (!isNew) {
    const $download = document.querySelector(".download");
    $download.classList.remove("hidden");
    $download.href = url;
  }

  if (DATA.kind == "Edit") {
    if (DATA.allow_upload && DATA.allow_delete) {
      const $moveFile = document.querySelector(".move-file");
      $moveFile.classList.remove("hidden");
      $moveFile.addEventListener("click", async () => {
        const query = location.href.slice(url.length);
        const newFileUrl = await doMovePath(url, false);
        if (newFileUrl) {
          location.href = newFileUrl + query;
        }
      });
    }

    if (DATA.allow_delete) {
      const $deleteFile = document.querySelector(".delete-file");
      $deleteFile.classList.remove("hidden");
      $deleteFile.addEventListener("click", async () => {
        const url = baseUrl();
        const name = baseName(url);
        await doDeletePath(name, url, () => {
          location.href = new URL(".", baseUrl()).href;
        });
      });
    }
  } else if (DATA.kind == "View") {
    $editor.readOnly = true;
  }

  if ((DATA.kind == "Edit" || isNew) && canSave) {
    const $saveBtn = document.querySelector(".save-btn");
    $saveBtn.classList.remove("hidden");
    $saveBtn.addEventListener("click", saveChange);
  }

  if (!DATA.editable) {
    const $notEditable = document.querySelector(".not-editable");
    const url = baseUrl();
    const ext = extName(baseName(url));
    if (IFRAME_FORMATS.find(v => v === ext)) {
      const sandbox = IFRAME_SANDBOX_FORMATS.find(v => v === ext) ? " sandbox" : "";
      $notEditable.insertAdjacentHTML("afterend", `<iframe src="${url}"${sandbox} width="100%" height="${window.innerHeight - 100}px"></iframe>`);
    } else {
      $notEditable.classList.remove("hidden");
      $notEditable.textContent = DATA.kind == "View"
        ? "Cannot preview because file is too large or binary."
        : "Cannot edit because file is too large or binary.";
    }
    return;
  }

  $editor.classList.remove("hidden");
  $editor.readOnly = !canSave;
  if (isNew) {
    $editor.value = "";
    $editor.focus();
    return;
  }
  try {
    const res = await fetch(baseUrl());
    await assertResOK(res);
    const encoding = getEncoding(res.headers.get("content-type"));
    if (encoding === "utf-8") {
      $editor.value = await res.text();
    } else {
      const bytes = await res.arrayBuffer();
      const dataView = new DataView(bytes);
      const decoder = new TextDecoder(encoding);
      $editor.value = decoder.decode(dataView);
    }
  } catch (err) {
    alert(`Failed to get file, ${err.message}`);
  }
}

/**
 * Delete path
 * @param {number} index
 * @returns
 */
async function deletePath(index) {
  const file = DATA.paths[index];
  if (!file) return;
  await doDeletePath(file.name, newUrl(file.name), () => {
    document.getElementById(`addPath${index}`)?.remove();
    DATA.paths[index] = null;
    if (!DATA.paths.find(v => !!v)) {
      $pathsTable.classList.add("hidden");
      $emptyFolder.textContent = DIR_EMPTY_NOTE;
      $emptyFolder.classList.remove("hidden");
    }
  });
}

async function doDeletePath(name, url, cb) {
  if (!confirm(`Delete \`${name}\`?`)) return;
  try {
    await checkAuth();
    const res = await fetch(url, {
      method: "DELETE",
    });
    await assertResOK(res);
    cb();
  } catch (err) {
    if (err.code === "readonly-descendant") {
      alert(`Cannot delete \`${name}\`: the directory contains read-only entries`);
    } else if (err.code === "delete-disabled") {
      alert(`Cannot delete \`${name}\`: delete is disabled`);
    } else {
      alert(`Cannot delete \`${name}\`, ${err.message}`);
    }
  }
}

/**
 * Move path
 * @param {number} index
 * @returns
 */
async function movePath(index) {
  const file = DATA.paths[index];
  if (!file) return;
  const fileUrl = newUrl(file.name);
  const sourceIsDir = file.path_type === "Dir";
  const newFileUrl = await doMovePath(fileUrl, sourceIsDir);
  if (newFileUrl) {
    location.reload();
  }
}

function normalizeMovePath(path) {
  const trimmed = path.replace(/\/+$/, "");
  return trimmed || "/";
}

async function doMovePath(fileUrl, sourceIsDir) {
  const fileUrlObj = new URL(fileUrl);

  const prefix = DATA.uri_prefix.slice(0, -1);

  const filePath = normalizeMovePath(decodeURIComponent(fileUrlObj.pathname.slice(prefix.length)));

  let newPath = prompt("Enter new path", filePath);
  if (!newPath) return;
  if (!newPath.startsWith("/")) {
    newPath = filePath.slice(0, filePath.lastIndexOf("/") + 1) + newPath;
  }
  newPath = normalizeMovePath(newPath);
  if (filePath === newPath) return;
  const encodePath = path => path.split("/").map(encodeURIComponent).join("/");
  const sourceName = filePath.split("/").pop();
  let targetPath = newPath;
  let targetUrl = fileUrlObj.origin + prefix + encodePath(targetPath);

  try {
    await checkAuth();
    let appended = false;
    while (true) {
      const res = await fetch(fileUrl, {
        method: "MOVE",
        headers: {
          "Destination": targetUrl,
          "Overwrite": "F",
        }
      });
      try {
        await assertResOK(res);
        return targetUrl;
      } catch (err) {
        if (err.code !== "destination-exists") throw err;
        if (err.destinationIsDir && !appended) {
          targetPath = targetPath.endsWith("/") ? `${targetPath}${sourceName}` : `${targetPath}/${sourceName}`;
          targetPath = normalizeMovePath(targetPath);
          if (filePath === targetPath) return;
          targetUrl = fileUrlObj.origin + prefix + encodePath(targetPath);
          appended = true;
          continue;
        }
        if (sourceIsDir !== err.destinationEntryIsDir) {
          alert(`Cannot move \`${filePath}\` to \`${targetPath}\`: source and destination types do not match`);
          return;
        }
        if (!confirm(err.destinationEntryIsDir ? "Override existing directory?" : "Override existing file?")) {
          return;
        }
        const res2 = await fetch(fileUrl, {
          method: "MOVE",
          headers: {
            "Destination": targetUrl,
            "Overwrite": "T",
          }
        });
        await assertResOK(res2);
        return targetUrl;
      }
    }
  } catch (err) {
    if (err.code === "readonly-descendant") {
      alert(`Cannot move \`${filePath}\`: the directory contains read-only entries`);
    } else if (err.code === "upload-disabled" || err.code === "delete-disabled") {
      alert(`Cannot move \`${filePath}\`: moving is disabled`);
    } else if (err.code === "destination-exists") {
      alert(`Cannot move \`${filePath}\` to \`${targetPath}\`: destination already exists`);
    } else {
      alert(`Cannot move \`${filePath}\` to \`${targetPath}\`, ${err.message}`);
    }
  }
}


/**
 * Save editor change
 */
async function saveChange() {
  try {
    await checkAuth();
    const headers = DATA.kind == "New" ? { "If-None-Match": "*" } : {};
    const res = await fetch(baseUrl(), {
      method: "PUT",
      headers,
      body: $editor.value,
    });
    await assertResOK(res);
    if (DATA.kind == "New") {
      location.href = baseUrl() + (DATA.allow_delete ? "?edit" : "?view");
    } else {
      location.reload();
    }
  } catch (err) {
    const name = baseName(baseUrl());
    if (err.code === "precondition-failed" && DATA.kind == "New") {
      alert(`Cannot create file \`${name}\`: it already exists`);
    } else if (err.code === "delete-disabled") {
      if (DATA.kind == "New") {
        alert(`Cannot create file \`${name}\`: it already exists`);
      } else {
        alert(`Cannot save file \`${name}\`: overwriting is disabled`);
      }
    } else if (err.code === "upload-disabled") {
      alert(`Cannot save file \`${name}\`: upload is disabled`);
    } else {
      alert(`Failed to save file, ${err.message}`);
    }
  }
}

async function checkAuth(variant) {
  if (!DATA.auth) return;
  const qs = variant ? `?${variant}` : "";
  const res = await fetch(baseUrl() + qs, {
    method: "CHECKAUTH",
  });
  await assertResOK(res);
  $loginBtn.classList.add("hidden");
  $logoutBtn.classList.remove("hidden");
  $userName.textContent = await res.text();
}

function logout() {
  if (!DATA.auth) return;
  const url = baseUrl();
  const xhr = new XMLHttpRequest();
  xhr.open("LOGOUT", url, true, DATA.user);
  xhr.onload = () => {
    location.href = url;
  }
  xhr.send();
}

/**
 * Create a folder
 * @param {string} name
 */
async function createFolder(name) {
  const url = newUrl(name);
  try {
    await checkAuth();
    const res = await fetch(url, {
      method: "MKCOL",
    });
    await assertResOK(res);
    location.href = url.endsWith("/") ? url : url + "/";
  } catch (err) {
    if (err.code === "already-exists") {
      alert(`Cannot create folder \`${name}\`: it already exists`);
    } else if (err.code === "upload-disabled") {
      alert(`Cannot create folder \`${name}\`: upload is disabled`);
    } else {
      alert(`Cannot create folder \`${name}\`, ${err.message}`);
    }
  }
}

async function createFile(name) {
  if (name.endsWith("/")) {
    return createFolder(name);
  }
  const url = newUrl(name);
  try {
    await checkAuth();
    const res = await fetch(url, {
      method: "PROPFIND",
      headers: { Depth: "0" },
    });
    if (res.status === 207) {
      alert(`Cannot create file \`${name}\`: it already exists`);
      return;
    }
    if (res.status !== 404) {
      await assertResOK(res);
    }
    const editorRes = await fetch(`${url}?edit&new`, {
      method: "HEAD",
    });
    if (!editorRes.ok) {
      await assertResOK(editorRes);
    }
    location.href = `${url}?edit&new`;
  } catch (err) {
    if (err.code === "upload-disabled") {
      alert(`Cannot create file \`${name}\`: upload is disabled`);
    } else {
      alert(`Cannot create file \`${name}\`, ${err.message}`);
    }
  }
}

async function addFileEntries(entries, dirs) {
  for (const entry of entries) {
    if (entry.isFile) {
      entry.file(file => {
        new Uploader(file, dirs).upload();
      });
    } else if (entry.isDirectory) {
      const dirReader = entry.createReader();

      const successCallback = entries => {
        if (entries.length > 0) {
          addFileEntries(entries, [...dirs, entry.name]);
          dirReader.readEntries(successCallback);
        }
      };

      dirReader.readEntries(successCallback);
    }
  }
}


function newUrl(name) {
  let url = baseUrl();
  if (!url.endsWith("/")) url += "/";
  url += name.split("/").map(encodeURIComponent).join("/");
  return url;
}

function baseUrl() {
  return location.href.split(/[?#]/)[0];
}

function baseName(url) {
  return decodeURIComponent(url.split("/").filter(v => v.length > 0).slice(-1)[0]);
}

function extName(filename) {
  const dotIndex = filename.lastIndexOf('.');

  if (dotIndex === -1 || dotIndex === 0 || dotIndex === filename.length - 1) {
    return '';
  }

  return filename.substring(dotIndex).toLowerCase();
}

function getPathSvg(path_type) {
  switch (path_type) {
    case "Dir":
      return ICONS.dir;
    case "SymlinkFile":
      return ICONS.symlinkFile;
    case "SymlinkDir":
      return ICONS.symlinkDir;
    default:
      return ICONS.file;
  }
}

function formatMtime(mtime) {
  if (!mtime) return "";
  const date = new Date(mtime);
  const year = date.getFullYear();
  const month = padZero(date.getMonth() + 1, 2);
  const day = padZero(date.getDate(), 2);
  const hours = padZero(date.getHours(), 2);
  const minutes = padZero(date.getMinutes(), 2);
  return `${year}-${month}-${day} ${hours}:${minutes}`;
}

function padZero(value, size) {
  return ("0".repeat(size) + value).slice(-1 * size);
}

function formatDirSize(size) {
  const unit = size === 1 ? "item" : "items";
  const num = size >= MAX_SUBPATHS_COUNT ? `>${MAX_SUBPATHS_COUNT - 1}` : `${size}`;
  return ` ${num} ${unit}`;
}

function formatFileSize(size, unit) {
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.max(0, unit ? sizes.indexOf(unit) : (size > 0 ? parseInt(Math.floor(Math.log(size) / Math.log(1024))) : 0));
  const raw = size > 0 ? size / Math.pow(1024, i) : 0;
  if (i === 0) return [Math.round(raw), "B"];
  return [raw.toFixed(1), sizes[i]];
}

function formatDuration(seconds) {
  if (!isFinite(seconds) || seconds <= 0) return "--:--";
  seconds = Math.ceil(seconds);
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds - h * 3600) / 60);
  const s = seconds - h * 3600 - m * 60;
  if (h > 0) return `${padZero(h, 2)}:${padZero(m, 2)}:${padZero(s, 2)}`;
  return `${padZero(m, 2)}:${padZero(s, 2)}`;
}

function formatUploadSize(uploaded, total) {
  const unit = formatFileSize(total)[1];
  const [uploadedValue] = formatFileSize(uploaded, unit);
  const [totalValue] = formatFileSize(total, unit);
  return `${uploadedValue}/${totalValue} ${unit}`;
}

function formatPercent(percent) {
  return Math.round(percent) + "%";
}

function encodedStr(rawStr) {
  return rawStr.replace(/[\u00A0-\u9999<>\&]/g, function (i) {
    return '&#' + i.charCodeAt(0) + ';';
  });
}

async function assertResOK(res) {
  if (!(res.status >= 200 && res.status < 300)) {
    const text = await res.text();
    const status = res.statusText ? `${res.status} ${res.statusText}` : `Invalid status ${res.status}`;
    const err = new Error(text || status);
    err.code = res.headers.get("x-dufs-error-code");
    err.destinationIsDir = res.headers.get("x-dufs-destination-is-dir") === "true";
    err.destinationEntryIsDir = res.headers.get("x-dufs-destination-entry-is-dir") === "true";
    throw err;
  }
}

function getEncoding(contentType) {
  const charset = contentType?.split(";")[1];
  if (/charset/i.test(charset)) {
    let encoding = charset.split("=")[1];
    if (encoding) {
      return encoding.toLowerCase();
    }
  }
  return 'utf-8';
}

// Parsing base64 strings with Unicode characters
function decodeBase64(base64String) {
  const binString = atob(base64String);
  const len = binString.length;
  const bytes = new Uint8Array(len);
  const arr = new Uint32Array(bytes.buffer, 0, Math.floor(len / 4));
  let i = 0;
  for (; i < arr.length; i++) {
    arr[i] = binString.charCodeAt(i * 4) |
      (binString.charCodeAt(i * 4 + 1) << 8) |
      (binString.charCodeAt(i * 4 + 2) << 16) |
      (binString.charCodeAt(i * 4 + 3) << 24);
  }
  for (i = i * 4; i < len; i++) {
    bytes[i] = binString.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}
