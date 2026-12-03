# Team biter’s Build-Bench Repair Agent

Team biter’s submission to the [Build-Bench Challenge](https://matrix.cstcloud.cn/build-bench/) repairs software package build failures across x86-64, AArch64, and RISC-V 64. It accompanies the ICSE 2027 competition report *Package Knowledge and Source Review for Cross-Architecture Build Repair at Build-Bench*.

## Repair workflow

1. **Prepare.** Read the failed build log and retrieve relevant entries from the [package knowledge base](src/knowledge/entries).
2. **Repair.** Use a language model and workspace tools to inspect source and build files and propose a patch.
3. **Review.** Check the candidate patch against the original failure and current source before handing it off to the Build-Bench evaluator.

The [workflow implementation](src/core/workflow.py) uses LangChain and LangGraph on Python 3.11.

## Agent entry point

The [agent manifest](agent.yaml) declares the following entry point. The Build-Bench runner supplies the case workspace and model configuration.

```sh
python -m src.main
```

The agent records its result and execution trace in `agent-result.json` and `agent-trace.json`.

## Competition artifact

Use the [pinned v0.5.0 submission](https://github.com/ze7er/biter-build-bench-agent/tree/77fd40e630096e984adc13c6ff813807b1463158) to cite or retrieve the original competition snapshot.
