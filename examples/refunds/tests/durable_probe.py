"""A workflow that makes effects through perform_effect with chosen activity ids
and timeouts, for testing the effect path in isolation. Kept free of heavy
imports so the workflow sandbox can load it."""

from dataclasses import dataclass, field
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError


@dataclass(frozen=True)
class Step:
    activity_id: str
    target: str
    request: dict
    start_to_close_s: float = 10
    attempts: int = 3
    backoff_s: float = 0.2


@dataclass(frozen=True)
class Probe:
    scope: str
    steps: list[Step] = field(default_factory=list)


@workflow.defn
class EffectProbe:
    @workflow.run
    async def run(self, probe: Probe) -> list:
        results = []
        for step in probe.steps:
            try:
                results.append(await workflow.execute_activity(
                    "perform_effect", {"target": step.target, "scope": probe.scope,
                                       "request": step.request},
                    activity_id=step.activity_id,
                    start_to_close_timeout=timedelta(seconds=step.start_to_close_s),
                    retry_policy=RetryPolicy(maximum_attempts=step.attempts,
                                             initial_interval=timedelta(seconds=step.backoff_s),
                                             backoff_coefficient=1.0)))
            except ActivityError as err:
                await workflow.execute_activity("mark_unknown", step.activity_id,
                                                start_to_close_timeout=timedelta(seconds=10))
                cause = err.cause
                code = cause.message if isinstance(cause, ApplicationError) else type(cause).__name__
                raise ApplicationError(code, non_retryable=True) from None
        return results
