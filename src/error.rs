use crate::http::body_full;
use crate::server::Response;

use headers::{ContentType, HeaderMapExt};
use hyper::header::{HeaderValue, ALLOW};
use hyper::StatusCode;

/// Response header carrying the machine-readable error reason.
pub const ERROR_CODE_HEADER: &str = "x-dufs-error-code";

/// Response header on `destination-exists` for `MOVE`, indicating whether the
/// existing destination resolves to a directory (following symlinks) and
/// should be treated as a directory container.
pub const DESTINATION_IS_DIR_HEADER: &str = "x-dufs-destination-is-dir";

/// Response header on `destination-exists` for `MOVE`, indicating whether the
/// destination entry itself is a directory (not following symlinks), matching
/// the type check used when overwriting.
pub const DESTINATION_ENTRY_IS_DIR_HEADER: &str = "x-dufs-destination-entry-is-dir";

/// Machine-readable reason for an error response.
///
/// Several different situations share the same HTTP status code (for example
/// an account without write permission and a `--allow-upload` disabled
/// server both return 403). Clients can tell them apart through
/// [`ERROR_CODE_HEADER`].
///
/// Error codes are intended for the dufs web UI and HTTP API clients. WebDAV
/// responses may also include this header. Most WebDAV error responses use
/// plain text with the status code, while RFC 4918 DAV XML is used for 207
/// responses and specific error conditions; clients should not treat the
/// header as protocol semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DufsErrorCode {
    // 400
    InvalidPath,
    InvalidUploadOffset,
    InvalidDepth,
    InvalidDestination,
    InvalidOverwrite,
    PartialPutNotSupported,
    MissingUploadOffset,
    // 403
    Forbidden,
    ReadonlyDescendant,
    UploadDisabled,
    DeleteDisabled,
    HashDisabled,
    IsADirectory,
    // 404
    ArchiveDisabled,
    // 405
    AlreadyExists,
    // 409
    Conflict,
    // 412
    PreconditionFailed,
    DestinationExists,
    // 417
    ExpectationFailed,
    // 500
    InternalError,
    // 501
    NotImplemented,
}

impl DufsErrorCode {
    /// Value of the [`ERROR_CODE_HEADER`] response header.
    pub const fn as_str(self) -> &'static str {
        use DufsErrorCode::*;
        match self {
            InvalidPath => "invalid-path",
            InvalidUploadOffset => "invalid-upload-offset",
            InvalidDepth => "invalid-depth",
            InvalidDestination => "invalid-destination",
            InvalidOverwrite => "invalid-overwrite",
            PartialPutNotSupported => "partial-put-not-supported",
            Forbidden => "forbidden",
            ReadonlyDescendant => "readonly-descendant",
            UploadDisabled => "upload-disabled",
            DeleteDisabled => "delete-disabled",
            HashDisabled => "hash-disabled",
            IsADirectory => "is-a-directory",
            InternalError => "internal-error",
            ArchiveDisabled => "archive-disabled",
            MissingUploadOffset => "missing-upload-offset",
            AlreadyExists => "already-exists",
            Conflict => "conflict",
            PreconditionFailed => "precondition-failed",
            DestinationExists => "destination-exists",
            ExpectationFailed => "expectation-failed",
            NotImplemented => "not-implemented",
        }
    }

    pub const fn status(self) -> StatusCode {
        use DufsErrorCode::*;
        match self {
            InvalidPath
            | InvalidUploadOffset
            | InvalidDepth
            | InvalidDestination
            | InvalidOverwrite
            | PartialPutNotSupported
            | MissingUploadOffset => StatusCode::BAD_REQUEST,
            Forbidden | ReadonlyDescendant | UploadDisabled | DeleteDisabled | HashDisabled
            | IsADirectory => StatusCode::FORBIDDEN,
            ArchiveDisabled => StatusCode::NOT_FOUND,
            AlreadyExists => StatusCode::METHOD_NOT_ALLOWED,
            Conflict => StatusCode::CONFLICT,
            PreconditionFailed | DestinationExists => StatusCode::PRECONDITION_FAILED,
            ExpectationFailed => StatusCode::EXPECTATION_FAILED,
            InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            NotImplemented => StatusCode::NOT_IMPLEMENTED,
        }
    }

    /// Default human-readable body. An empty string means no body.
    pub const fn message(self) -> &'static str {
        use DufsErrorCode::*;
        match self {
            InvalidPath => "Invalid Path",
            InvalidUploadOffset => "Invalid X-Update-Range Header",
            InvalidDepth => "Invalid depth: expected 0, 1, or infinity.",
            InvalidDestination => "Invalid Destination",
            InvalidOverwrite => "Invalid Overwrite header",
            PartialPutNotSupported => "Partial PUT is not supported",
            Forbidden => "Forbidden",
            ReadonlyDescendant => "Forbidden: the target directory contains read-only entries",
            UploadDisabled => "Forbidden: upload is disabled",
            DeleteDisabled => "Forbidden: delete is disabled",
            HashDisabled => "Forbidden: hash is disabled",
            IsADirectory => "Forbidden: target is a directory",
            InternalError => "Internal Server Error: failed to access the directory",
            ArchiveDisabled => "Not Found",
            MissingUploadOffset => "",
            AlreadyExists => "Already exists",
            ExpectationFailed => "Expectation Failed",
            Conflict => "Conflict",
            PreconditionFailed | DestinationExists | NotImplemented => "",
        }
    }

    /// Write this error, including its code header and default body, into
    /// `res`.
    pub fn respond(self, res: &mut Response) {
        self.respond_with(res, self.message());
    }

    /// Same as [`Self::respond`], but with a dynamic human-readable body.
    pub fn respond_with(self, res: &mut Response, message: &str) {
        let status = self.status();
        *res.status_mut() = status;
        res.headers_mut()
            .insert(ERROR_CODE_HEADER, HeaderValue::from_static(self.as_str()));
        if !message.is_empty() {
            res.headers_mut()
                .typed_insert(ContentType::from(mime_guess::mime::TEXT_PLAIN_UTF_8));
            *res.body_mut() = body_full(message.to_string());
        }
    }

    /// Respond with a 405 and the `Allow` value computed for the target.
    ///
    /// RFC 9110 §15.5.6 requires a 405 response to list the supported methods;
    /// callers must provide the resource-specific list rather than a static
    /// server-wide one.
    pub fn respond_method_not_allowed(self, res: &mut Response, allow: &HeaderValue) {
        debug_assert_eq!(self.status(), StatusCode::METHOD_NOT_ALLOWED);
        self.respond(res);
        res.headers_mut().insert(ALLOW, allow.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_error_uses_server_error_status() {
        assert_eq!(
            DufsErrorCode::InternalError.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(DufsErrorCode::InternalError.as_str(), "internal-error");
        assert!(!DufsErrorCode::InternalError.message().contains("Forbidden"));
    }

    #[test]
    fn codes_are_unique() {
        use DufsErrorCode::*;
        const ALL: [DufsErrorCode; 21] = [
            InvalidPath,
            InvalidUploadOffset,
            InvalidDepth,
            InvalidDestination,
            InvalidOverwrite,
            PartialPutNotSupported,
            Forbidden,
            ReadonlyDescendant,
            UploadDisabled,
            DeleteDisabled,
            HashDisabled,
            IsADirectory,
            InternalError,
            ArchiveDisabled,
            MissingUploadOffset,
            AlreadyExists,
            Conflict,
            PreconditionFailed,
            DestinationExists,
            ExpectationFailed,
            NotImplemented,
        ];
        let mut codes = std::collections::HashSet::new();
        for code in ALL {
            assert!(
                codes.insert(code.as_str()),
                "duplicate code {}",
                code.as_str()
            );
        }
    }

    #[test]
    fn error_codes_map_to_status_and_message() {
        use DufsErrorCode::*;
        for (code, name, status, message) in [
            (
                InvalidPath,
                "invalid-path",
                StatusCode::BAD_REQUEST,
                "Invalid Path",
            ),
            (
                InvalidUploadOffset,
                "invalid-upload-offset",
                StatusCode::BAD_REQUEST,
                "Invalid X-Update-Range Header",
            ),
            (
                InvalidDepth,
                "invalid-depth",
                StatusCode::BAD_REQUEST,
                "Invalid depth: expected 0, 1, or infinity.",
            ),
            (
                InvalidDestination,
                "invalid-destination",
                StatusCode::BAD_REQUEST,
                "Invalid Destination",
            ),
            (
                InvalidOverwrite,
                "invalid-overwrite",
                StatusCode::BAD_REQUEST,
                "Invalid Overwrite header",
            ),
            (
                PartialPutNotSupported,
                "partial-put-not-supported",
                StatusCode::BAD_REQUEST,
                "Partial PUT is not supported",
            ),
            (Forbidden, "forbidden", StatusCode::FORBIDDEN, "Forbidden"),
            (
                ReadonlyDescendant,
                "readonly-descendant",
                StatusCode::FORBIDDEN,
                "Forbidden: the target directory contains read-only entries",
            ),
            (
                UploadDisabled,
                "upload-disabled",
                StatusCode::FORBIDDEN,
                "Forbidden: upload is disabled",
            ),
            (
                DeleteDisabled,
                "delete-disabled",
                StatusCode::FORBIDDEN,
                "Forbidden: delete is disabled",
            ),
            (
                HashDisabled,
                "hash-disabled",
                StatusCode::FORBIDDEN,
                "Forbidden: hash is disabled",
            ),
            (
                IsADirectory,
                "is-a-directory",
                StatusCode::FORBIDDEN,
                "Forbidden: target is a directory",
            ),
            (
                InternalError,
                "internal-error",
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error: failed to access the directory",
            ),
            (
                ArchiveDisabled,
                "archive-disabled",
                StatusCode::NOT_FOUND,
                "Not Found",
            ),
            (
                MissingUploadOffset,
                "missing-upload-offset",
                StatusCode::BAD_REQUEST,
                "",
            ),
            (
                AlreadyExists,
                "already-exists",
                StatusCode::METHOD_NOT_ALLOWED,
                "Already exists",
            ),
            (Conflict, "conflict", StatusCode::CONFLICT, "Conflict"),
            (
                PreconditionFailed,
                "precondition-failed",
                StatusCode::PRECONDITION_FAILED,
                "",
            ),
            (
                DestinationExists,
                "destination-exists",
                StatusCode::PRECONDITION_FAILED,
                "",
            ),
            (
                ExpectationFailed,
                "expectation-failed",
                StatusCode::EXPECTATION_FAILED,
                "Expectation Failed",
            ),
            (
                NotImplemented,
                "not-implemented",
                StatusCode::NOT_IMPLEMENTED,
                "",
            ),
        ] {
            assert_eq!(code.as_str(), name);
            assert_eq!(code.status(), status, "{name}");
            assert_eq!(code.message(), message, "{name}");
        }
        let mut res = crate::server::Response::default();
        AlreadyExists.respond_method_not_allowed(&mut res, &HeaderValue::from_static("GET, HEAD"));
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(res.headers()[ERROR_CODE_HEADER], "already-exists");
        assert_eq!(res.headers()[ALLOW], "GET, HEAD");
    }
}
