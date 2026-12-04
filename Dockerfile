# ---- Stage 1: builder ----
FROM python:3.13-slim AS builder

WORKDIR /app

COPY app/requirements.txt .

RUN pip install --no-cache-dir --target=/app/packages -r requirements.txt

COPY app/ .


# ---- Stage 2: runtime ----
FROM gcr.io/distroless/python3-debian13:nonroot

WORKDIR /app

COPY --from=builder /app /app                          

ENV PYTHONPATH=/app/packages                                

USER 65532

EXPOSE 8080

CMD ["main.py"]