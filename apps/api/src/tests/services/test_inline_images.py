from io import BytesIO
import unittest
from PIL import Image

from src.services.blocks.inline_images import rendition


class InlineImagesTest(unittest.TestCase):
    def test_preview_decodes_and_preserves_aspect_and_alpha(self):
        src = BytesIO()
        Image.new("RGBA", (2000, 1000), (50, 80, 90, 128)).save(src, "PNG")
        with Image.open(BytesIO(rendition(src.getvalue()))) as preview:
            self.assertEqual((preview.format, preview.size, preview.mode), ("WEBP", (1280, 640), "RGBA"))

    def test_jpeg_has_no_animation_attribute_on_older_pillow(self):
        src = BytesIO()
        Image.new("RGB", (600, 400)).save(src, "JPEG")
        self.assertLess(len(rendition(src.getvalue())), src.tell())

    def test_animation_falls_back_to_original(self):
        src = BytesIO()
        Image.new("RGB", (100, 100)).save(src, "PNG", save_all=True,
            append_images=[Image.new("RGB", (100, 100), "white")])
        self.assertIsNone(rendition(src.getvalue()))



def test_upload_and_backfill_share_the_same_preview(tmp_path):
    from unittest.mock import Mock
    from src.services.blocks.inline_images import prepare_upload, SUFFIX

    key = "content/orgs/o/courses/c/activities/a/dynamic/blocks/imageBlock/b/image.png"
    path = tmp_path / "image.png"
    Image.new("RGB", (2048, 1024), "yellow").save(path)
    client = Mock()
    prepare_upload(key, path, client, "bucket", '"original"')
    args = client.put_object.call_args.kwargs
    assert args["Key"] == key + SUFFIX
    assert args["Metadata"] == {"source-etag": "original"}
    assert args["ContentType"] == "image/webp"
    assert args["IfNoneMatch"] == "*"
    client.get_object.assert_not_called()
    prepare_upload(key, path)
    assert (tmp_path / ("image.png" + SUFFIX)).read_bytes() == args["Body"]
    assert Image.open(path).size == (2048, 1024)


def test_other_assets_and_unsupported_images_do_not_create_objects(tmp_path):
    from unittest.mock import Mock
    from src.services.blocks.inline_images import prepare_upload
    client = Mock()
    path = tmp_path / "file.png"
    prepare_upload("content/orgs/o/logos/file.png", path, client)
    path.write_bytes(b"unreadable")
    prepare_upload("content/orgs/o/courses/c/activities/a/dynamic/blocks/imageBlock/b/file.png", path, client)
    assert not client.mock_calls


def test_racing_backfill_requires_the_same_source():
    import pytest
    from unittest.mock import Mock
    from botocore.exceptions import ClientError
    from src.services.blocks.inline_images import put_preview
    client = Mock()
    client.put_object.side_effect = ClientError({"ResponseMetadata": {"HTTPStatusCode": 412},
                                                 "Error": {"Code": "PreconditionFailed"}}, "PutObject")
    client.head_object.return_value = {"Metadata": {"source-etag": "old"}}
    with pytest.raises(ValueError, match="Conflicting source"):
        put_preview(client, "bucket", "key", "new", b"x")
    put_preview(client, "bucket", "key", "old", b"x")


def test_archive_transfers_only_omit_derivatives_in_image_blocks():
    from src.services.blocks.inline_images import SUFFIX, derived_files
    names = ["real.png", "standalone.webp", "real.png" + SUFFIX, "notes" + SUFFIX]
    assert derived_files("dynamic/blocks/imageBlock/block_1", names) == {names[2]}
    assert derived_files("dynamic/blocks/documentBlock/block_1", names) == set()
