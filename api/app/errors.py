"""Safe error reporting: clients get a generic message plus a short reference;
the real exception (with traceback) goes to the log under the same reference."""
import logging
import uuid

logger = logging.getLogger("av.errors")


def new_ref() -> str:
    return uuid.uuid4().hex[:8]


def internal_error_message(ref: str) -> str:
    return f"Internal server error (ref: {ref})"


def scan_internal_error_message(ref: str) -> str:
    return f"Internal error while scanning (ref: {ref})"


def log_internal_error(context: str, exc: BaseException) -> str:
    """Log `exc` with its traceback and return the reference to give the client."""
    ref = new_ref()
    logger.error("%s (ref: %s): %r", context, ref, exc, exc_info=exc)
    return ref
