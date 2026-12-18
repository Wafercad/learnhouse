import asyncio
import logging
from typing import Literal, Optional
from botocore.exceptions import BotoCoreError, ClientError
import os
import mimetypes
import tempfile
from pathlib import Path
from fastapi import HTTPException, UploadFile
from config.config import get_learnhouse_config
from src.security.file_validation import validate_upload
from src.services.blocks.inline_images import BLOCK, prepare_upload
from src.services.utils.video_processing import ensure_faststart
from src.services.courses.transfer.storage_utils import (
    get_storage_client,
    get_s3_bucket_name,
)

logger = logging.getLogger(__name__)


_CONTENT_ROOT = "content"


def _safe_content_path(*parts: str) -> str:
    """Build a path under the content root and confirm (via realpath +
    commonpath) that user-supplied parts can't escape it. Returns the
    canonicalized absolute path; raises HTTP 400 on any traversal attempt."""
    for part in parts:
        if part is None or "\x00" in part or ".." in str(part).replace("\\", "/").split("/"):
            raise HTTPException(status_code=400, detail="Invalid file path")
    base_real = os.path.realpath(_CONTENT_ROOT)
    full_real = os.path.realpath(os.path.join(_CONTENT_ROOT, *parts))
    try:
        contained = full_real == base_real or os.path.commonpath([base_real, full_real]) == base_real
    except ValueError:
        contained = False
    if not contained:
        raise HTTPException(status_code=400, detail="Invalid file path")
    return full_real


def ensure_directory_exists(directory: str):
    if not os.path.exists(directory):
        os.makedirs(directory)


async def upload_file(
    file: UploadFile,
    directory: str,
    type_of_dir: Literal["orgs", "users"],
    uuid: str,
    allowed_types: list[str],
    filename_prefix: str,
    max_size: Optional[int] = None,
) -> str:
    """
    Secure file upload with validation.
    
    Args:
        file: The uploaded file
        directory: Target directory (e.g., "logos", "avatars")
        type_of_dir: "orgs" or "users"
        uuid: Organization or user UUID
        allowed_types: List of allowed file types ('image', 'video', 'document')
        filename_prefix: Prefix for the generated filename
        max_size: Maximum file size in bytes (optional)
        
    Returns:
        The saved filename
    """
    from uuid import uuid4
    from src.security.file_validation import get_safe_filename
    
    # Validate the file
    content_type, content = validate_upload(file, allowed_types, max_size)

    filename = get_safe_filename(
        file.filename, f"{uuid4()}_{filename_prefix}", content_type=content_type
    )
    
    # Save the file
    await upload_content(
        directory=directory,
        type_of_dir=type_of_dir,
        uuid=uuid,
        file_binary=content,
        file_and_format=filename,
        allowed_formats=None,  # Already validated
    )
    
    return filename


async def upload_content(
    directory: str,
    type_of_dir: Literal["orgs", "users"],
    uuid: str,  # org_uuid or user_uuid
    file_binary: bytes,
    file_and_format: str,
    allowed_formats: Optional[list[str]] = None,
):
    if (not file_and_format or "/" in file_and_format or "\\" in file_and_format
            or ".." in file_and_format or "\x00" in file_and_format):
        raise HTTPException(status_code=400, detail="Invalid file name")
    # Get Learnhouse Config
    learnhouse_config = get_learnhouse_config()

    file_format = file_and_format.split(".")[-1].strip().lower()

    # Get content delivery method
    content_delivery = learnhouse_config.hosting_config.content_delivery.type

    # Check if format file is allowed
    if allowed_formats:
        if file_format not in allowed_formats:
            raise HTTPException(
                status_code=400,
                detail=f"File format {file_format} not allowed",
            )

    # Canonicalize + containment-check the destination so a crafted filename or
    # directory can't escape the content root (prevents path traversal).
    safe_dir = _safe_content_path(type_of_dir, uuid, directory)
    safe_path = _safe_content_path(type_of_dir, uuid, directory, file_and_format)

    key = f"content/{type_of_dir}/{uuid}/{directory}/{file_and_format}"
    if content_delivery == "filesystem":
        ensure_directory_exists(safe_dir)
        # upload file to server
        with open(safe_path, "wb") as f:
            f.write(file_binary)
            f.close()
        # Move the MP4 index atom to the front so long videos stream/seek
        # smoothly over HTTP (no-op for non-MP4 and when ffmpeg is absent).
        # Runs in a thread — the ffmpeg subprocess must not block the event loop.
        await asyncio.to_thread(ensure_faststart, safe_path)
        if BLOCK.fullmatch(key):
            await asyncio.to_thread(prepare_upload, key, Path(safe_path))

    elif content_delivery == "s3api":
        s3 = get_storage_client()
        if s3 is None:
            raise HTTPException(status_code=503, detail="Media storage is unavailable")
        bucket_name = get_s3_bucket_name()
        s3_key = key
        # Processing scratch is ephemeral and never a second durable copy.
        # The context also removes scratch after encoding or upload failure.
        with tempfile.TemporaryDirectory(prefix="learnhouse-upload-") as scratch:
            local_path = str(Path(scratch) / ("upload." + file_format))
            await asyncio.to_thread(Path(local_path).write_bytes, file_binary)
            await asyncio.to_thread(ensure_faststart, local_path)
            content_type = mimetypes.guess_type(file_and_format)[0] or "application/octet-stream"
            try:
                await asyncio.to_thread(s3.upload_file, local_path, bucket_name, s3_key,
                    ExtraArgs={"ContentType": content_type})
                info = await asyncio.to_thread(s3.head_object, Bucket=bucket_name, Key=s3_key)
                if BLOCK.fullmatch(key):
                    await asyncio.to_thread(prepare_upload, key, Path(local_path), s3, bucket_name, info["ETag"])
            except (ClientError, BotoCoreError) as exc:
                logger.warning("Object storage upload failed (%s)", type(exc).__name__)
                raise HTTPException(status_code=503, detail="Media storage is unavailable") from exc
    else:
        raise HTTPException(status_code=503, detail="Media storage is not configured")


async def read_content(
    directory: str,
    type_of_dir: Literal["orgs", "users"],
    uuid: str,  # org_uuid or user_uuid
    file_and_format: str,
) -> bytes:
    """Read raw bytes for a stored content file (filesystem or S3/R2).

    The symmetric counterpart of :func:`upload_content`. Used e.g. to feed a
    previously-generated image back into the model for iterative editing without
    a client round-trip (no CORS/credentials concerns). Path parts are
    traversal-guarded; raises HTTP 404 when the file is missing.
    """
    # Defense in depth: the filesystem branch is guarded by _safe_content_path,
    # but the S3 branch builds the key by string interpolation — reject any
    # separators/traversal in the caller-supplied filename for both.
    if (
        not file_and_format
        or "/" in file_and_format
        or "\\" in file_and_format
        or ".." in file_and_format
        or "\x00" in file_and_format
    ):
        raise HTTPException(status_code=400, detail="Invalid file name")

    _safe_content_path(type_of_dir, uuid, directory, file_and_format)
    learnhouse_config = get_learnhouse_config()
    content_delivery = learnhouse_config.hosting_config.content_delivery.type

    if content_delivery == "s3api":
        s3 = get_storage_client()
        if s3 is None:
            raise HTTPException(status_code=503, detail="Media storage is unavailable")
        bucket_name = get_s3_bucket_name()
        s3_key = f"content/{type_of_dir}/{uuid}/{directory}/{file_and_format}"
        try:
            resp = await asyncio.to_thread(s3.get_object, Bucket=bucket_name, Key=s3_key)
            try:
                return await asyncio.to_thread(resp["Body"].read)
            finally:
                resp["Body"].close()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in {"NoSuchKey", "404", "NotFound"}:
                raise HTTPException(status_code=404, detail="File not found") from exc
            raise HTTPException(status_code=503, detail="Media storage is unavailable") from exc
        except BotoCoreError as exc:
            raise HTTPException(status_code=503, detail="Media storage is unavailable") from exc

    if content_delivery != "filesystem":
        raise HTTPException(status_code=503, detail="Media storage is not configured")
    # filesystem
    safe_path = _safe_content_path(type_of_dir, uuid, directory, file_and_format)
    if not os.path.exists(safe_path):
        raise HTTPException(status_code=404, detail="File not found")
    return await asyncio.to_thread(_read_file_bytes, safe_path)


def _read_file_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


async def delete_content(
    directory: str,
    type_of_dir: str,
    uuid: str,
    file_and_format: str,
) -> bool:
    """Remove one stored content file. Mirrors `upload_content`'s path rules and
    delivery modes, so a file written by that function is removable by this one.

    Returns True when something was removed, False when there was nothing to
    remove. A missing file is NOT an error: replace and delete both call this,
    and a caller that has already lost its file still wants its row cleaned up.
    Storage failures are logged rather than raised for the same reason — a stale
    object is litter, but a 500 here would leave the course pointing at a file
    the user asked to be rid of.
    """
    if not file_and_format:
        return False

    learnhouse_config = get_learnhouse_config()
    content_delivery = learnhouse_config.hosting_config.content_delivery.type

    if content_delivery == "filesystem":
        try:
            safe_path = _safe_content_path(type_of_dir, uuid, directory, file_and_format)
        except HTTPException:
            # A stored name that no longer canonicalizes is not something to
            # delete by guessing at; leave it and let the row be cleared.
            logger.warning("Refusing to delete an uncanonical content path: %r", file_and_format)
            return False
        try:
            os.remove(safe_path)
        except FileNotFoundError:
            return False
        except OSError as err:
            logger.error("Could not delete content file %s: %s", safe_path, err)
            return False
        return True

    elif content_delivery == "s3api":
        s3 = get_storage_client()
        bucket_name = get_s3_bucket_name()
        s3_key = f"content/{type_of_dir}/{uuid}/{directory}/{file_and_format}"
        try:
            await asyncio.to_thread(s3.delete_object, Bucket=bucket_name, Key=s3_key)
        except (ClientError, BotoCoreError) as err:
            logger.error("S3 delete failed for %s: %s", s3_key, err)
            return False
        return True

    return False
