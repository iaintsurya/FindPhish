"""Reading a link out of a QR code picture.

The picture is only ever decoded. Whatever the code contains is handed to
the normal scoring pipeline and is never opened.

There are limits on the size of a picture, because a very large image
would use a lot of memory for no good reason.
"""
from __future__ import annotations

import io
import os
from dataclasses import dataclass

# The largest picture we accept.
MAX_IMAGE_BYTES = 10 * 1024 * 1024

# The largest picture we will decode, by width and height.
MAX_IMAGE_PIXELS = 40_000_000

# The largest edge of a picture we accept.
MAX_IMAGE_EDGE = 8000


@dataclass
class QrResult:
    """What was found in the picture."""

    content: str = ""
    error: str = ""
    path: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and bool(self.content)


def _require_opencv():
    try:
        import cv2  # noqa: F401
        return cv2
    except ImportError:
        raise RuntimeError(
            "reading QR codes needs opencv, install it with "
            "'pip install findphish[qr]'") from None


def read_qr_from_bytes(data: bytes, path: str = "") -> QrResult:
    """Read a link out of a QR code picture held in memory."""
    result = QrResult(path=path)
    if not data:
        result.error = "the picture is empty"
        return result
    if len(data) > MAX_IMAGE_BYTES:
        result.error = f"the picture is larger than {MAX_IMAGE_BYTES // (1024 * 1024)} MB"
        return result

    cv2 = _require_opencv()
    import numpy as np

    array = np.frombuffer(data, dtype=np.uint8)
    picture = cv2.imdecode(array, cv2.IMREAD_COLOR)
    if picture is None:
        result.error = "the file is not a picture that can be read"
        return result

    height, width = picture.shape[:2]
    if width > MAX_IMAGE_EDGE or height > MAX_IMAGE_EDGE:
        result.error = "the picture is too large to read"
        return result
    if width * height > MAX_IMAGE_PIXELS:
        result.error = "the picture has too many pixels to read"
        return result

    detector = cv2.QRCodeDetector()
    content, points, _ = detector.detectAndDecode(picture)
    if not content:
        # a code inside a photo is sometimes too small or too blurry, so it
        # is worth another try after enlarging and greyscaling
        grey = cv2.cvtColor(picture, cv2.COLOR_BGR2GRAY)
        grey = cv2.resize(grey, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        content, points, _ = detector.detectAndDecode(grey)

    if not content:
        result.error = "no QR code could be found in that picture"
        return result

    result.content = content.strip()
    return result


def read_qr(path: str) -> QrResult:
    """Read a link out of a QR code picture on disk."""
    if not os.path.exists(path):
        return QrResult(path=path, error=f"there is no file at {path}")
    try:
        size = os.path.getsize(path)
    except OSError as error:
        return QrResult(path=path, error=f"the file could not be read: {error}")
    if size > MAX_IMAGE_BYTES:
        return QrResult(path=path,
                        error=f"the picture is larger than {MAX_IMAGE_BYTES // (1024 * 1024)} MB")
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_IMAGE_BYTES + 1)
    except OSError as error:
        return QrResult(path=path, error=f"the file could not be read: {error}")
    return read_qr_from_bytes(data, path=path)
