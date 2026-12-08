FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY aegisflow ./aegisflow
COPY frontend ./frontend
COPY examples ./examples
COPY scripts ./scripts

RUN pip install --no-cache-dir -e .

EXPOSE 8090

CMD ["uvicorn", "aegisflow.api.main:app", "--host", "0.0.0.0", "--port", "8090"]
