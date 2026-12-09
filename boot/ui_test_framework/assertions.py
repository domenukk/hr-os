"""
Visual Assertions & Pixel Differential Engine
==============================================
Provides mathematical pixel matching, color density assertions,
MSE/PSNR differential comparisons, and strict Acid2 standards verification.
"""
import sys
sys.dont_write_bytecode = True

import io
import math
import os
from typing import Dict, List, Optional, Tuple, TypeAlias
from PIL import Image
import numpy as np

ImageInput: TypeAlias = Image.Image | str | os.PathLike[str] | bytes | np.ndarray


class ImageDiffResult:
    """Telemetry data from frame differential comparison."""

    def __init__(
        self,
        delta_pixels: int,
        total_pixels: int,
        delta_percent: float,
        mse: float,
        psnr: float,
        is_dynamic: bool,
    ):
        self.delta_pixels = delta_pixels
        self.total_pixels = total_pixels
        self.delta_percent = delta_percent
        self.mse = mse
        self.psnr = psnr
        self.is_dynamic = is_dynamic

    def __repr__(self) -> str:
        return (
            f"ImageDiffResult(Δpx={self.delta_pixels} ({self.delta_percent:.2f}%), "
            f"MSE={self.mse:.2f}, PSNR={self.psnr:.2f}dB, Dynamic={self.is_dynamic})"
        )


class Acid2Report:
    """Detailed pixel metrics from Acid2 standards evaluation."""

    def __init__(
        self,
        passed: bool,
        red_pixels: int,
        yellow_pixels: int,
        black_pixels: int,
        blue_hover_pixels: int,
        message: str,
    ):
        self.passed = passed
        self.red_pixels = red_pixels
        self.yellow_pixels = yellow_pixels
        self.black_pixels = black_pixels
        self.blue_hover_pixels = blue_hover_pixels
        self.message = message

    def __repr__(self) -> str:
        status = "PASS" if self.passed else "FAIL"
        return (
            f"Acid2Report({status}: red={self.red_pixels}, yellow={self.yellow_pixels}, "
            f"black={self.black_pixels}, blue_hover={self.blue_hover_pixels} | {self.message})"
        )


class VisualAssertions:
    """Assertion library for image and screendump validation."""

    @staticmethod
    def to_image(img_input: ImageInput) -> Image.Image:
        """Normalizes various image formats to RGB PIL Image."""
        if isinstance(img_input, Image.Image):
            return img_input.convert("RGB")
        elif isinstance(img_input, (str, os.PathLike)):
            return Image.open(img_input).convert("RGB")
        elif isinstance(img_input, bytes):
            return Image.open(io.BytesIO(img_input)).convert("RGB")
        elif isinstance(img_input, np.ndarray):
            return Image.fromarray(img_input.astype(np.uint8)).convert("RGB")
        raise ValueError(f"Cannot convert input of type {type(img_input)} to Image")

    @classmethod
    def count_matching_pixels(
        cls,
        image: ImageInput,
        target_rgb: Tuple[int, int, int],
        tolerance: int = 10,
        bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> int:
        """Counts pixels within tolerance of target_rgb within optional bbox (ymin, ymax, xmin, xmax)."""
        img = cls.to_image(image)
        arr = np.array(img, dtype=np.int32)
        if bbox:
            ymin, ymax, xmin, xmax = bbox
            arr = arr[ymin:ymax, xmin:xmax]

        target = np.array(target_rgb, dtype=np.int32)
        diff = np.max(np.abs(arr - target), axis=2)
        return int(np.sum(diff <= tolerance))

    @classmethod
    def assert_color_present(
        cls,
        image: ImageInput,
        target_rgb: Tuple[int, int, int],
        min_pixels: int = 100,
        tolerance: int = 10,
        bbox: Optional[Tuple[int, int, int, int]] = None,
        description: str = "",
    ) -> Tuple[bool, str, int]:
        """Asserts that at least min_pixels matching target_rgb exist."""
        count = cls.count_matching_pixels(image, target_rgb, tolerance=tolerance, bbox=bbox)
        desc = f" ({description})" if description else ""
        if count >= min_pixels:
            return True, f"Color match PASSED{desc}: {count} pixels >= {min_pixels}", count
        else:
            return False, f"Color match FAILED{desc}: found {count} pixels < expected {min_pixels}", count

    @classmethod
    def assert_color_absent(
        cls,
        image: ImageInput,
        target_rgb: Tuple[int, int, int],
        max_pixels: int = 0,
        tolerance: int = 10,
        bbox: Optional[Tuple[int, int, int, int]] = None,
        description: str = "",
    ) -> Tuple[bool, str, int]:
        """Asserts that at most max_pixels matching target_rgb exist."""
        count = cls.count_matching_pixels(image, target_rgb, tolerance=tolerance, bbox=bbox)
        desc = f" ({description})" if description else ""
        if count <= max_pixels:
            return True, f"Color absence PASSED{desc}: {count} pixels <= {max_pixels}", count
        else:
            return False, f"Color absence FAILED{desc}: found {count} forbidden pixels > {max_pixels}", count

    @classmethod
    def compute_image_diff(
        cls,
        img1_input: ImageInput,
        img2_input: ImageInput,
        pixel_threshold: int = 15,
    ) -> ImageDiffResult:
        """Computes MSE, PSNR, and changed pixel count between two frames."""
        img1 = cls.to_image(img1_input)
        img2 = cls.to_image(img2_input)

        if img1.size != img2.size:
            img2 = img2.resize(img1.size)

        arr1 = np.array(img1, dtype=np.float32)
        arr2 = np.array(img2, dtype=np.float32)
        total_pixels = arr1.shape[0] * arr1.shape[1]

        diff = np.abs(arr1 - arr2)
        max_channel_diff = np.max(diff, axis=2)
        changed_mask = max_channel_diff > pixel_threshold
        delta_pixels = int(np.sum(changed_mask))
        delta_percent = (delta_pixels / total_pixels) * 100.0

        mse = float(np.mean((arr1 - arr2) ** 2))
        psnr = 99.99 if mse == 0 else float(20 * math.log10(255.0 / math.sqrt(mse)))
        is_dynamic = delta_pixels > 0 and mse > 0.1

        return ImageDiffResult(
            delta_pixels=delta_pixels,
            total_pixels=total_pixels,
            delta_percent=delta_percent,
            mse=mse,
            psnr=psnr,
            is_dynamic=is_dynamic,
        )

    @classmethod
    def assert_visual_change(
        cls,
        img1: ImageInput,
        img2: ImageInput,
        min_delta_pixels: int = 50,
        threshold: int = 15,
        description: str = "",
    ) -> Tuple[bool, str, ImageDiffResult]:
        """Asserts that an action caused a visible rendering update."""
        diff = cls.compute_image_diff(img1, img2, pixel_threshold=threshold)
        desc = f" ({description})" if description else ""
        if diff.delta_pixels >= min_delta_pixels:
            return True, f"Visual change PASSED{desc}: {diff.delta_pixels} pixels changed >= {min_delta_pixels} (MSE: {diff.mse:.2f})", diff
        else:
            return False, f"Visual change FAILED{desc}: only {diff.delta_pixels} pixels changed < expected {min_delta_pixels}", diff

    @classmethod
    def assert_visual_stable(
        cls,
        img1: ImageInput,
        img2: ImageInput,
        max_delta_pixels: int = 10,
        threshold: int = 15,
        description: str = "",
    ) -> Tuple[bool, str, ImageDiffResult]:
        """Asserts that frames remain visually identical."""
        diff = cls.compute_image_diff(img1, img2, pixel_threshold=threshold)
        desc = f" ({description})" if description else ""
        if diff.delta_pixels <= max_delta_pixels:
            return True, f"Visual stability PASSED{desc}: {diff.delta_pixels} pixels changed <= {max_delta_pixels}", diff
        else:
            return False, f"Visual stability FAILED{desc}: {diff.delta_pixels} pixels changed > allowed {max_delta_pixels}", diff

    @classmethod
    def assert_acid2_compliance(
        cls,
        image: ImageInput,
        face_bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> Acid2Report:
        """Evaluates Acid2 standard resting face: 0 red, >=2500 yellow, >=1500 black."""
        img = cls.to_image(image)
        arr = np.array(img, dtype=np.uint8)
        h, w, _ = arr.shape

        if face_bbox:
            ymin, ymax, xmin, xmax = face_bbox
            face = arr[ymin:ymax, xmin:xmax]
        else:
            ymin = min(42, int(h * 0.08))
            ymax = min(586, int(h * 0.95))
            xmin = min(20, int(w * 0.03))
            xmax = min(560, int(w * 0.70))
            face = arr[ymin:ymax, xmin:xmax]

        # Red Error pixels: R > 200, G < 60, B < 60
        is_red = (face[:, :, 0] > 200) & (face[:, :, 1] < 60) & (face[:, :, 2] < 60)
        red_count = int(np.sum(is_red))

        # Yellow Skin pixels: R > 200, G > 200, B < 60
        is_yellow = (face[:, :, 0] > 200) & (face[:, :, 1] > 200) & (face[:, :, 2] < 60)
        yellow_count = int(np.sum(is_yellow))

        # Black Contour pixels: R < 40, G < 40, B < 40
        is_black = (face[:, :, 0] < 40) & (face[:, :, 1] < 40) & (face[:, :, 2] < 40)
        black_count = int(np.sum(is_black))

        if red_count > 0:
            return Acid2Report(
                passed=False,
                red_pixels=red_count,
                yellow_pixels=yellow_count,
                black_pixels=black_count,
                blue_hover_pixels=0,
                message=f"Acid2 FAILED: {red_count} red failure pixels detected in face region!",
            )
        if yellow_count < 2500:
            return Acid2Report(
                passed=False,
                red_pixels=red_count,
                yellow_pixels=yellow_count,
                black_pixels=black_count,
                blue_hover_pixels=0,
                message=f"Acid2 FAILED: Insufficient yellow face skin pixels ({yellow_count} < 2500)",
            )
        if black_count < 1500:
            return Acid2Report(
                passed=False,
                red_pixels=red_count,
                yellow_pixels=yellow_count,
                black_pixels=black_count,
                blue_hover_pixels=0,
                message=f"Acid2 FAILED: Insufficient black contour pixels ({black_count} < 1500)",
            )

        return Acid2Report(
            passed=True,
            red_pixels=red_count,
            yellow_pixels=yellow_count,
            black_pixels=black_count,
            blue_hover_pixels=0,
            message=f"Acid2 Resting Face PASSED: 0 red pixels, {yellow_count} yellow pixels, {black_count} black pixels.",
        )

    @classmethod
    def assert_acid2_hover(
        cls,
        resting_image: ImageInput,
        hover_image: ImageInput,
        nose_bbox: Optional[Tuple[int, int, int, int]] = None,
    ) -> Tuple[bool, str, int]:
        """Asserts that hovering the nose turns it blue (min 20 blue pixels)."""
        img_hover = cls.to_image(hover_image)
        arr_hover = np.array(img_hover, dtype=np.uint8)
        h, w, _ = arr_hover.shape

        if nose_bbox:
            ymin, ymax, xmin, xmax = nose_bbox
            nose = arr_hover[ymin:ymax, xmin:xmax]
        else:
            ymin = min(250, int(h * 0.40))
            ymax = min(420, int(h * 0.75))
            xmin = min(120, int(w * 0.15))
            xmax = min(280, int(w * 0.40))
            nose = arr_hover[ymin:ymax, xmin:xmax]

        # Blue pixels: B > 150, R < 100, G < 160
        is_blue = (nose[:, :, 2] > 150) & (nose[:, :, 0] < 100) & (nose[:, :, 1] < 160)
        blue_count = int(np.sum(is_blue))

        if blue_count >= 20:
            return True, f"Acid2 Nose Hover PASSED: {blue_count} blue hover pixels detected (>= 20)", blue_count
        else:
            return False, f"Acid2 Nose Hover FAILED: only {blue_count} blue pixels detected (< 20)", blue_count
