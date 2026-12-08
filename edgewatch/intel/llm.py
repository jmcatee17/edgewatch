"""One structured-output call to an OpenAI model, as Ask EdgeWatch makes them: no copy kept at
OpenAI (store=False), tracing off unless asked for, and the cost worked out from the token counts."""
from __future__ import annotations

from ..config import settings


async def structured(name: str, instructions: str, output_type, prompt: str, model: str | None = None):
    """(parsed output, cost in USD) for one prompt; output_type None means plain text."""
    from agents import Agent, ModelSettings, Runner
    from ..chat.agent import NO_RETENTION, _cost, _setup
    _setup()
    model = model or settings.chat_model
    agent = Agent(name=name, instructions=instructions, output_type=output_type, model=model,
                  model_settings=ModelSettings(**NO_RETENTION))
    res = await Runner.run(agent, prompt, max_turns=1)
    u = res.context_wrapper.usage
    return res.final_output, _cost(model, int(u.input_tokens or 0), int(u.output_tokens or 0))
