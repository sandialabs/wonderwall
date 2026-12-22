ARG PYTHON_IMAGE=python:3.13-slim

FROM ${PYTHON_IMAGE} AS runtime

WORKDIR /app

ENV POETRY_VIRTUALENVS_CREATE=false \
    POETRY_NO_INTERACTION=1

# Keep this in sync with the Poetry version that generates poetry.lock
RUN pip install --no-cache-dir poetry==2.5.3

# Install locked runtime dependencies first so this layer is cached
# until pyproject.toml or poetry.lock change
COPY pyproject.toml poetry.lock ./
RUN poetry install --only main --no-root && \
    pip uninstall -y poetry && \
    rm -rf ~/.cache/pypoetry

COPY wonderwall/ ./wonderwall/

RUN mkdir -p static && \
    useradd -r -u 999 appuser && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 80 443

ENV LOG_LEVEL=INFO

CMD ["python", "-m", "wonderwall"]
