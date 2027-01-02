"""Drain an ADK turn before deciding whether its final text can be used."""
from contextlib import aclosing


class TurnError(RuntimeError):
    """An ADK stream ended without a usable answer."""


async def final_text(events):
    # ADK can signal failure with an event, an exception, or both. Drain the
    # stream so its root task and tracing context finish in the same context.
    failed = False
    answer = []
    async with aclosing(events):
        async for event in events:
            if event.error_code:
                failed = True
            if event.is_final_response() and event.content:
                for part in event.content.parts or []:
                    if getattr(part, "text", None):
                        answer.append(part.text)
    text = "".join(answer).strip()
    if failed or not text:
        raise TurnError("model turn interrupted")
    return text
