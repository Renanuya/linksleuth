# LinkSleuth

**Got a strange message? Don't tap it. Paste it.**

Scam texts work because checking a link means opening it, and most people cannot tell `ptt-kargo-takip.top` from the real postal service. LinkSleuth is an AI investigator that opens the link for you, on a server, and shows the evidence in plain words.

Track: **AI + Cybersecurity** / Social Good.

## How it works

1. You paste an SMS, e-mail or chat message (English, Turkish or other languages).
2. An agent (an LLM with tool calling) plans the investigation and picks tools:
   - `open_link`: follows redirects without touching your device and reports whether the page asks for a password, card or ID number
   - `domain_age`: asks the public RDAP registry when the domain was registered
   - `check_address`: brand imitation, punycode, bare IPs, throwaway endings
3. It reports a verdict, an explanation and next steps. Every step is streamed to the screen.

### Why it is not just a wrapper

- The verdict has a **floor set by hard evidence**. A model that is fooled by text inside a message or web page cannot make a flagged link look clean.
- The basic checks run even if the model skips them, and the app keeps working in a rule-based mode if the model is unavailable. The screen says which mode produced the answer.
- The server fetches hostile URLs behind an SSRF guard: private, loopback and metadata addresses are refused inside the socket's DNS lookup, so DNS rebinding does not work.

## Run it

```bash
npm test
npm run dev        # http://127.0.0.1:3217
```

Without a model credential it runs in rule-based mode. Set `AI_GATEWAY_API_KEY` for the agent, or deploy on Vercel, where the built-in OIDC token is used. `AGENT_MODEL` selects the model.

No dependencies.

## Limits

- A new, clean-looking scam site can pass every check. "No red flags" never means safe.
- Some registries (including `.tr`) do not publish registration dates.
- Pages that build their form with JavaScript are not rendered.
- Do not paste personal data: the message is sent to the model provider.

## Built during the hackathon, and AI disclosure

Created from scratch on December 26–27, 2026. **The code, text and demo were written with heavy use of generative AI (Claude, by Anthropic)**, directed and submitted by [@Renanuya](https://github.com/Renanuya). The product itself calls a third-party language model through Vercel AI Gateway. Also submitted to more than one student hackathon running in the same period.

## License

MIT
