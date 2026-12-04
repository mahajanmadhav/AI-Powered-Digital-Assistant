"""Local QR image decoding; decoded URLs are never opened by this module."""
from __future__ import annotations

from urllib.parse import urlparse

import cv2
import numpy as np


class QRDecodeError(ValueError):
    """Raised when an uploaded image cannot provide QR content."""


def decode_qr_image(image_bytes: bytes) -> str:
    """Decode one QR code from image bytes using OpenCV only."""
    if not image_bytes:
        raise QRDecodeError("The uploaded image is empty.")
    image = cv2.imdecode(np.frombuffer(image_bytes, dtype=np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise QRDecodeError("This image could not be read. Upload a valid PNG or JPG file.")
    try:
        content, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
    except cv2.error as error:
        raise QRDecodeError("QR decoding failed for this image.") from error
    if not content:
        raise QRDecodeError("No QR code was detected in this image. Use a clear, uncropped QR-code image and try again.")
    return content


def is_web_url(content: str) -> bool:
    """Recognise only explicit HTTP(S) URLs; this function does not fetch them."""
    parsed = urlparse(content.strip())
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.hostname)
