rule model_artifact_python_execution_indicators
{
    meta:
        id = "yara-model-001"
        title = "Python code-execution indicators in a model artifact"
        description = "Flags model artifacts that combine a pickle reduce hook with process or eval markers. These are indicators that deserve review, not proof that a file is malicious."
        author = "defender-content-pack contributors"
        date = "2026-12-16"
        level = "high"
        status = "experimental"
        reference_1 = "https://attack.mitre.org/techniques/T1565/001/"
        reference_2 = "https://huggingface.co/docs/hub/security-pickle"
        falsepositive_1 = "Research notebooks or model cards that discuss pickle internals"
        falsepositive_2 = "Legitimate custom layers that serialize a reduce method and import subprocess"
        tag_1 = "model-tampering"
        tag_2 = "ai-app"
        attack = "T1565.001,T1059.006"
        license = "DRL-1.1"

    strings:
        $reduce = "__reduce__" ascii
        $system = "posix.system" ascii
        $subprocess = "subprocess" ascii
        $eval = "eval(" ascii
        $exec = "exec(" ascii

    condition:
        $reduce and any of ($system, $subprocess, $eval, $exec)
}
