"""Метрики в формате Prometheus (NFR-08) — источник данных для оценки в п. 3.3.

kleidi_gateway_overhead_seconds — время, которое шлюз тратит на собственные
проверки (аутентификация, авторизация, лимиты, поиск ПДн, маршрутизация)
до обращения к модели. Это «накладные расходы» шлюза, которые не зависят
от скорости самой модели.
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest

from kleidi.audit import AuditEvent


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.requests = Counter(
            "kleidi_requests_total", "Запросы к моделям по решению и коду ответа",
            ["decision", "rule", "backend", "status"], registry=self.registry)
        self.tokens = Counter(
            "kleidi_tokens_total", "Обработанные токены", ["backend", "direction"],
            registry=self.registry)
        self.cost = Counter(
            "kleidi_cost_rub_total", "Расходы на модели, руб.", ["backend"],
            registry=self.registry)
        self.pii = Counter(
            "kleidi_pii_detected_total", "Запросы с найденными ПДн по типу", ["type"],
            registry=self.registry)
        self.injections = Counter(
            "kleidi_injection_suspected_total", "Запросы с признаками внедрения инструкций",
            registry=self.registry)
        self.auth_failures = Counter(
            "kleidi_auth_failures_total", "Неудачные попытки аутентификации",
            registry=self.registry)
        self.latency = Histogram(
            "kleidi_request_duration_seconds", "Полное время обработки запроса",
            ["backend"], registry=self.registry,
            buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120))
        self.overhead = Histogram(
            "kleidi_gateway_overhead_seconds", "Накладные расходы шлюза до обращения к модели",
            registry=self.registry,
            buckets=(0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25))

    def observe(self, event: AuditEvent) -> None:
        if event.decision == "auth_failed":
            self.auth_failures.inc()
            return
        backend = event.backend or "-"
        self.requests.labels(event.decision, event.rule or "-", backend, str(event.status)).inc()
        if event.tokens_in or event.tokens_out:
            self.tokens.labels(backend, "in").inc(event.tokens_in)
            self.tokens.labels(backend, "out").inc(event.tokens_out)
        if event.cost_rub:
            self.cost.labels(backend).inc(event.cost_rub)
        for code in filter(None, event.pii_types.split(",")):
            self.pii.labels(code).inc()
        if event.injection:
            self.injections.inc()
        if event.backend and event.latency_ms:
            self.latency.labels(backend).observe(event.latency_ms / 1000)

    def render(self) -> bytes:
        return generate_latest(self.registry)
