FROM python:3.12-slim

# nmap requis pour python-nmap
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /code

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000
