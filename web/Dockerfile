FROM python:3.12-slim
WORKDIR /app
COPY web/requirements.txt /app/web/requirements.txt
RUN pip install --no-cache-dir -r web/requirements.txt
COPY ioc_analyzer /app/ioc_analyzer
COPY web /app/web
CMD ["uvicorn", "web.app:app", "--host", "0.0.0.0", "--port", "8000"]
