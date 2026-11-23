---
name: JPEG capture-time tag placement
description: Compatibility note for reading EXIF capture timestamps from TIFF directories in JPEG files.
---

EXIF `DateTimeOriginal` and `DateTimeDigitized` tags may appear in the primary TIFF IFD, not only in the Exif sub-IFD. Read these tags from both locations and display the most specific timestamp without repeating identical values.

**Why:** A valid user-provided JPEG stored these tags in IFD0, so the normal Exif sub-IFD lookup omitted the capture time.

**How to apply:** When maintaining EXIF parsing or adding image fixtures, keep tag mapping compatible with both IFD placements and test the actual metadata presentation.
