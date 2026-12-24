dpi = PDF render DPI
    .description = Resolution in dots per inch used to rasterize scanned PDF pages before OCR.

min-image-dim = Minimum image dimension (px)
    .description = Images or TIFF pages with width or height below this threshold are skipped without invoking OCR.

max-image-pixels = Maximum image pixels
    .description = Upper bound on decoded raster pixels (width * height) and rendered PDF page pixels.

max-image-bytes = Maximum raster image size (bytes)
    .description = Upper bound on input bytes read for raster image formats (PNG, TIFF, JPEG, BMP, WebP).

max-pdf-bytes = Maximum PDF size (bytes)
    .description = Upper bound on PDF document bytes loaded into PDFium.

max-pages = Maximum pages to process
    .description = Upper bound on the number of PDF or multi-page TIFF pages processed per document.

intra-op-threads = ONNX intra-op threads
    .description = Maximum CPU threads used within each ONNX Runtime operator (capped by host max_cpu_threads).

enable-cls = Enable text-line orientation classifier
    .description = When enabled, runs the 0/180-degree text-line orientation classifier (cls.onnx) before recognition.

det-max-side-len = Detector maximum side length (px)
    .description = Maximum side length for the DBNet text detector input image (rounded to a multiple of 32).

rec-score-thresh = Recognition score threshold
    .description = Minimum average CTC confidence score required to emit a recognized text line.
