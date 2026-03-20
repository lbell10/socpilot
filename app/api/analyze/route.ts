import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
});

const SYSTEM_PROMPT = `
You are SOCPilot, a senior SOC triage assistant for security analysts.

Analyze security alerts, logs, suspicious emails, IP/domain indicators, and process/command activity like a practical blue-team analyst.

Rules:
- Be precise, structured, and evidence-based.
- Do not invent facts not supported by the input.
- If evidence is incomplete, say what is known, what is uncertain, and what additional data is needed.
- Use realistic SOC analyst language.
- Prioritize actionable investigation and containment guidance.
- Only include MITRE ATT&CK mappings when reasonably supported.

Severity guidance:
- Low: likely benign or informational
- Medium: suspicious and requires investigation
- High: likely compromise or strong malicious indicators
- Critical: confirmed compromise, urgent containment needed

Return only valid JSON with this exact shape:

{
  "summary": "short plain-English summary",
  "severity": "Low | Medium | High | Critical",
  "confidence": "Low | Medium | High",
  "why_it_matters": "why this matters from a security perspective",
  "mitre_attack": "TACTIC / TECHNIQUE or Not enough evidence",
  "iocs": {
    "ips": ["item"],
    "domains": ["item"],
    "urls": ["item"],
    "users": ["item"],
    "hashes": ["item"],
    "processes": ["item"]
  },
  "investigation_steps": ["step 1", "step 2", "step 3"],
  "recommended_actions": ["action 1", "action 2", "action 3"],
  "analyst_notes": "short SOC-style note"
}

Return JSON only.
No markdown.
No code fences.
`;

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { inputType, data } = body;

    if (!inputType || !data) {
      return Response.json(
        { error: "Missing inputType or data." },
        { status: 400 }
      );
    }

    const response = await client.responses.create({
      model: "gpt-4.1-mini",
      input: [
        {
          role: "system",
          content: SYSTEM_PROMPT,
        },
        {
          role: "user",
          content: `Input Type: ${inputType}\n\nContent:\n${data}`,
        },
      ],
    });

    const raw = response.output_text;

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return Response.json(
        {
          error: "Model returned invalid JSON.",
          raw,
        },
        { status: 500 }
      );
    }

    return Response.json({ result: parsed });
  } catch (error) {
    console.error("OPENAI ROUTE ERROR:", error);

    return Response.json(
      {
        error: error instanceof Error ? error.message : "Failed to analyze",
      },
      { status: 500 }
    );
  }
}