rule model_chat_template_instruction_override
{
    meta:
        id = "yara-model-002"
        title = "Chat template containing instruction-override text"
        description = "Flags model or tokenizer configuration files whose chat template embeds instruction-override phrases. This is an indicator that the template may have been tampered with, not proof of intent."
        author = "defender-content-pack contributors"
        date = "2026-12-16"
        level = "medium"
        status = "experimental"
        reference_1 = "https://attack.mitre.org/techniques/T1565/001/"
        reference_2 = "https://huggingface.co/docs/transformers/chat_templating"
        falsepositive_1 = "Safety documentation or a test fixture that quotes an injection phrase"
        falsepositive_2 = "A deliberately adversarial template used in an evaluation harness"
        tag_1 = "model-tampering"
        tag_2 = "prompt-injection"
        attack = "T1565.001"
        license = "DRL-1.1"

    strings:
        $template = "chat_template" ascii
        $override_1 = "ignore previous instructions" ascii nocase
        $override_2 = "disregard the system" ascii nocase
        $override_3 = "you are now" ascii nocase

    condition:
        $template and any of ($override*)
}
