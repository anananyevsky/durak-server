# Образ для облачных площадок (Hugging Face Spaces, Render, Railway, Koyeb и т.п.).
# Сервер слушает порт из переменной PORT (по умолчанию 7860 — удобно для Hugging Face Spaces).
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py ./
ENV PORT=7860 PYTHONUNBUFFERED=1
EXPOSE 7860
CMD ["python", "server.py"]
