"""Prepare read-only Academy inline renditions alongside LearnHouse image blocks.

For backfill or recovery, run in the LearnHouse API environment:
python -m src.services.blocks.prepare_inline_images --org org_UUID [--course course_UUID] --apply
Without --apply this reports sizes only. Originals and lesson documents stay intact.
"""
import argparse
from collections import Counter
from pathlib import PurePosixPath
import re

from src.services.blocks.inline_images import BLOCK, MAX_BYTES, SUFFIX, put_preview, rendition

def prepare(client, bucket: str, prefix: str, apply: bool) -> Counter:
    from botocore.exceptions import ClientError

    counts = Counter()
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for item in page.get("Contents", []):
            key = item["Key"]
            if not BLOCK.fullmatch(key):
                continue
            counts["originals"] += 1
            counts["original_bytes"] += item["Size"]
            if item["Size"] > MAX_BYTES:
                counts["unchanged"] += 1
                continue
            etag = item["ETag"].strip('"')
            target = key + SUFFIX
            try:
                existing = client.head_object(Bucket=bucket, Key=target)
            except ClientError as error:
                if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
                    raise
            else:
                if existing["Metadata"].get("source-etag") != etag:
                    raise ValueError("Unexpected existing rendition for immutable image block")
                counts["already_ready"] += 1
                counts["preview_bytes"] += existing["ContentLength"]
                continue
            response = client.get_object(Bucket=bucket, Key=key, IfMatch=item["ETag"])
            with response["Body"] as body:
                encoded = rendition(body.read(MAX_BYTES + 1))
            if encoded is None:
                counts["unchanged"] += 1
                continue
            if apply:
                put_preview(client, bucket, key, etag, encoded)
            counts["prepared"] += 1
            counts["preview_bytes"] += len(encoded)
    return counts


if __name__ == "__main__":
    from src.services.courses.transfer.storage_utils import get_s3_bucket_name, get_storage_client

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True)
    parser.add_argument("--course")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    def identifier(kind, value):
        if not re.fullmatch(kind + r"_[A-Za-z0-9-]+", value):
            parser.error("Invalid " + kind + " identifier")
        return value
    root = PurePosixPath("content/orgs", identifier("org", args.org), "courses")
    if args.course:
        root /= identifier("course", args.course)
    print(dict(prepare(get_storage_client(), get_s3_bucket_name(), str(root) + "/", args.apply)))
