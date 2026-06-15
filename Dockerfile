FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p logs config

EXPOSE 2222 2121 5000

CMD ["python", "main.py"]
