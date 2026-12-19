# Образ для облачных хостингов (Hugging Face Spaces, Render, Railway, Koyeb и т.п.).
# Сервер слушает порт из переменной окружения PORT (по умолчанию 7860 — порт, который ждёт Hugging Face Spaces).
FROM python:3.12-slim
WORKDIR /app
COPY server.py ./
ENV PORT=7860 PYTHONUNBUFFERED=1
EXPOSE 7860
CMD ["python", "server.py"]
