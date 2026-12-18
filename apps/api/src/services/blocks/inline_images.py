"""Derived previews for immutable lesson image blocks."""
import logging
from io import BytesIO
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import BoundedSemaphore
import os
import re

from PIL import Image, ImageOps

SUFFIX = ".inline-v1.webp"
MAX_BYTES = 32 * 1024 * 1024
MAX_PIXELS = 24_000_000
BLOCK = re.compile(r"content/orgs/[^/]+/courses/[^/]+/activities/[^/]+/dynamic/blocks/imageBlock/[^/]+/[^/]+\.(png|jpe?g)$", re.I)


def derived_files(directory: str, names: list[str]) -> set[str]:
    """Identify only generated lesson previews in archives or extracted packages."""
    if Path(directory).parent.name != "imageBlock":
        return set()
    return {name for name in names if name.endswith(SUFFIX)
            and name.removesuffix(SUFFIX).lower().endswith((".png", ".jpg", ".jpeg"))}


# Cap simultaneous pixel buffers in both the authoring API and the backfill.
_encoders = BoundedSemaphore(2)


def rendition(data: bytes) -> bytes | None:
    if len(data) > MAX_BYTES:
        return None
    with _encoders:
        return _encode(data)


def _encode(data: bytes) -> bytes | None:
    with Image.open(BytesIO(data), formats=("JPEG", "PNG")) as image:
        if image.width * image.height > MAX_PIXELS or getattr(image, "is_animated", False):
            return None
        oriented = ImageOps.exif_transpose(image)
        oriented.thumbnail((1280, 1280), Image.Resampling.LANCZOS)
        output = BytesIO()
        oriented.save(output, "WEBP", quality=88, method=4, icc_profile=image.info.get("icc_profile", b""))
        return output.getvalue() if output.tell() < len(data) else None


def put_preview(client, bucket: str, key: str, etag: str, encoded: bytes) -> None:
    """A duplicate preparation may safely win the conditional write."""
    from botocore.exceptions import ClientError
    try:
        client.put_object(Bucket=bucket, Key=key + SUFFIX, Body=encoded, ContentType="image/webp",
                          Metadata={"source-etag": etag.strip('"')}, IfNoneMatch="*")
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
            raise
        stored = client.head_object(Bucket=bucket, Key=key + SUFFIX)
        if stored["Metadata"].get("source-etag") != etag.strip('"'):
            raise ValueError("Conflicting source for immutable image block") from error


def prepare_upload(key: str, path: Path, client=None, bucket: str = "", etag: str = "") -> None:
    """Prepare only the newly imported file. No bucket scan or original download."""
    if not BLOCK.fullmatch(key) or path.stat().st_size > MAX_BYTES:
        return
    with path.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    try:
        encoded = rendition(data)
    except (OSError, Image.DecompressionBombError, ValueError):
        # An unsupported original remains available through the player's fallback.
        logging.getLogger(__name__).warning("Lesson preview skipped: unsupported image")
        return
    if encoded is None:
        return
    if client is not None:
        if not etag:
            etag = client.head_object(Bucket=bucket, Key=key)["ETag"]
        put_preview(client, bucket, key, etag, encoded)
    else:
        with NamedTemporaryFile(dir=path.parent, delete=False) as temp:
            try:
                temp.write(encoded)
                temp.close()
                os.replace(temp.name, str(path) + SUFFIX)
            finally:
                Path(temp.name).unlink(missing_ok=True)
