FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 SW_HOST=0.0.0.0
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m sw && mkdir -p /app/data && chown -R sw /app/data
USER sw
EXPOSE 5000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/')" || exit 1
CMD ["python", "run.py"]
