# Framework image: runs the baseline-aware regression pipeline.
FROM python:3.11-slim

# Keep Python output unbuffered so logs stream in CI.
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies first, so this layer caches unless requirements change.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the framework source and the schema it needs.
COPY framework/ ./framework/

# The runner is the default entry point; arguments are supplied at run time.
ENTRYPOINT ["python", "-m", "framework.pipeline.run"]