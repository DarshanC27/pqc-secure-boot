# Tool container for the whole project. Only this build step uses the internet.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-arm-none-eabi binutils-arm-none-eabi patch python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
# The Python packages come from docker/wheels, so this step needs no network.
COPY requirements.txt /opt/requirements.txt
COPY wheels /opt/wheels
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --no-index --find-links /opt/wheels --require-hashes -r /opt/requirements.txt
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /work
