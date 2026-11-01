"""Durable execution on Temporal (optional: `uv sync --group temporal`).

The core library never imports this package. Workflows produce evidence and
make effects; people move rulings, in the register, never through Temporal.

Clients and workers use DATA_CONVERTER: failures keep their fixed code and
lose their stack traces, which would put file paths and source lines into
history. Workers identify as IDENTITY, not as pid@hostname.
"""

from temporalio.converter import DataConverter, DefaultFailureConverter

IDENTITY = "eitl"


class NoStackTraces(DefaultFailureConverter):
    def to_failure(self, exception, payload_converter, failure):
        super().to_failure(exception, payload_converter, failure)
        while True:
            failure.stack_trace = ""
            if not failure.HasField("cause"):
                break
            failure = failure.cause


DATA_CONVERTER = DataConverter(failure_converter_class=NoStackTraces)
