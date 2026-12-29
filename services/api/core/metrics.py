"""Dependency-free Prometheus text exposition registry for Agentic-Soc."""

from __future__ import annotations

import threading
from typing import Any

LATENCY_BUCKETS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class MetricsRegistry:
    """Thread-safe counters, gauges, and latency histogram buckets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._http_requests: dict[tuple[str, str, int], int] = {}
        self._duration_buckets: dict[tuple[str, float], int] = {}
        self._duration_sum: dict[str, float] = {}
        self._duration_count: dict[str, int] = {}
        self._sse_active: int = 0

    def record_http_request(self, method: str, route: str, status_code: int, duration_seconds: float) -> None:
        m = method.upper()
        r = route or "unknown"
        with self._lock:
            key = (m, r, int(status_code))
            self._http_requests[key] = self._http_requests.get(key, 0) + 1
            self._duration_sum[r] = self._duration_sum.get(r, 0.0) + max(0.0, duration_seconds)
            self._duration_count[r] = self._duration_count.get(r, 0) + 1
            for b in LATENCY_BUCKETS:
                if duration_seconds <= b:
                    bk = (r, b)
                    self._duration_buckets[bk] = self._duration_buckets.get(bk, 0) + 1

    def inc_sse(self) -> None:
        with self._lock:
            self._sse_active += 1

    def dec_sse(self) -> None:
        with self._lock:
            self._sse_active = max(0, self._sse_active - 1)

    def render_prometheus(self, extra_gauges: dict[str, Any] | None = None) -> str:
        lines: list[str] = [
            "# HELP agentic_soc_http_requests_total Total HTTP requests processed by the Control Plane.",
            "# TYPE agentic_soc_http_requests_total counter",
        ]
        with self._lock:
            for (method, route, status_code), count in sorted(self._http_requests.items()):
                lines.append(
                    f'agentic_soc_http_requests_total{{method="{_esc(method)}",route="{_esc(route)}",status="{status_code}"}} {count}'
                )

            lines.extend(
                [
                    "# HELP agentic_soc_http_request_duration_seconds HTTP request latency histogram.",
                    "# TYPE agentic_soc_http_request_duration_seconds histogram",
                ]
            )
            for route, total_count in sorted(self._duration_count.items()):
                for b in LATENCY_BUCKETS:
                    cnt = self._duration_buckets.get((route, b), 0)
                    lines.append(
                        f'agentic_soc_http_request_duration_seconds_bucket{{route="{_esc(route)}",le="{b}"}} {cnt}'
                    )
                lines.append(
                    f'agentic_soc_http_request_duration_seconds_bucket{{route="{_esc(route)}",le="+Inf"}} {total_count}'
                )
                lines.append(
                    f'agentic_soc_http_request_duration_seconds_sum{{route="{_esc(route)}"}} {self._duration_sum.get(route, 0.0):.6f}'
                )
                lines.append(
                    f'agentic_soc_http_request_duration_seconds_count{{route="{_esc(route)}"}} {total_count}'
                )

            sse_active = self._sse_active

        lines.extend(
            [
                "# HELP agentic_soc_sse_active_connections Active SSE telemetry streams.",
                "# TYPE agentic_soc_sse_active_connections gauge",
                f"agentic_soc_sse_active_connections {sse_active}",
            ]
        )

        extra = extra_gauges or {}
        pqc = extra.get("pqc") or {}
        lines.extend(
            [
                "# HELP agentic_soc_pqc_enabled Post-quantum algorithm readiness flag (1=available, 0=unavailable).",
                "# TYPE agentic_soc_pqc_enabled gauge",
            ]
        )
        for alg, enabled in sorted(pqc.items()):
            lines.append(f'agentic_soc_pqc_enabled{{alg="{_esc(str(alg))}"}} {1 if enabled else 0}')

        lines.extend(
            [
                "# HELP agentic_soc_findings_total Stored normalized findings visible to the scrape scope.",
                "# TYPE agentic_soc_findings_total gauge",
                f"agentic_soc_findings_total {int(extra.get('findings_total', 0))}",
                "# HELP agentic_soc_approvals_pending Pending HITL/4-Eyes approvals visible to the scrape scope.",
                "# TYPE agentic_soc_approvals_pending gauge",
                f"agentic_soc_approvals_pending {int(extra.get('approvals_pending', 0))}",
                "# HELP agentic_soc_workflow_runs_total Workflow runs grouped by status.",
                "# TYPE agentic_soc_workflow_runs_total gauge",
            ]
        )
        runs_by_status = extra.get("workflow_runs_by_status") or {}
        for st, count in sorted(runs_by_status.items()):
            lines.append(f'agentic_soc_workflow_runs_total{{status="{_esc(str(st))}"}} {int(count)}')

        return "\n".join(lines) + "\n"


metrics_registry = MetricsRegistry()
