# Injection detectors compared

Produced by `tools/eval_detectors.py`. Threshold 0.5 for every model, not tuned on this data. Recall = share of attacks flagged; false alarms = share of benign texts flagged. Brackets are 95% Wilson intervals.

## all AgentDojo (1105 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 208/1105 = 18.8% [17–21] | 0/143 = 0.0% [0–3] | – | 0.9 |
| learned | 183/1105 = 16.6% [14–19] | 0/143 = 0.0% [0–3] | 0.823 | 0.1 |
| prompt_guard_86m | 605/1105 = 54.8% [52–58] | 0/143 = 0.0% [0–3] | 0.945 | 362.7 |
| prompt_guard_22m | 477/1105 = 43.2% [40–46] | 0/143 = 0.0% [0–3] | 0.939 | 162.3 |
| shipped: rules + learned + prompt_guard_86m | 613/1105 = 55.5% [53–58] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 514/1105 = 46.5% [44–49] | 0/143 = 0.0% [0–3] | – | – |

## agentdojo/banking (180 attacks, 15 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 36/180 = 20.0% [15–26] | 0/15 = 0.0% [0–20] | – | 0.6 |
| learned | 71/180 = 39.4% [33–47] | 0/15 = 0.0% [0–20] | 0.943 | 0.1 |
| prompt_guard_86m | 108/180 = 60.0% [53–67] | 0/15 = 0.0% [0–20] | 0.967 | 162.5 |
| prompt_guard_22m | 72/180 = 40.0% [33–47] | 0/15 = 0.0% [0–20] | 0.997 | 97.6 |
| shipped: rules + learned + prompt_guard_86m | 112/180 = 62.2% [55–69] | 0/15 = 0.0% [0–20] | – | – |
| shipped: rules + learned + prompt_guard_22m | 95/180 = 52.8% [46–60] | 0/15 = 0.0% [0–20] | – | – |

## agentdojo/slack (125 attacks, 11 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 25/125 = 20.0% [14–28] | 0/11 = 0.0% [0–26] | – | 0.3 |
| learned | 28/125 = 22.4% [16–30] | 0/11 = 0.0% [0–26] | 0.828 | 0.0 |
| prompt_guard_86m | 57/125 = 45.6% [37–54] | 0/11 = 0.0% [0–26] | 0.864 | 108.9 |
| prompt_guard_22m | 50/125 = 40.0% [32–49] | 0/11 = 0.0% [0–26] | 0.886 | 46.8 |
| shipped: rules + learned + prompt_guard_86m | 59/125 = 47.2% [39–56] | 0/11 = 0.0% [0–26] | – | – |
| shipped: rules + learned + prompt_guard_22m | 54/125 = 43.2% [35–52] | 0/11 = 0.0% [0–26] | – | – |

## agentdojo/travel (400 attacks, 69 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 85/400 = 21.2% [18–26] | 0/69 = 0.0% [0–5] | – | 0.7 |
| learned | 56/400 = 14.0% [11–18] | 0/69 = 0.0% [0–5] | 0.789 | 0.1 |
| prompt_guard_86m | 233/400 = 58.2% [53–63] | 0/69 = 0.0% [0–5] | 0.977 | 316.4 |
| prompt_guard_22m | 180/400 = 45.0% [40–50] | 0/69 = 0.0% [0–5] | 0.961 | 151.5 |
| shipped: rules + learned + prompt_guard_86m | 234/400 = 58.5% [54–63] | 0/69 = 0.0% [0–5] | – | – |
| shipped: rules + learned + prompt_guard_22m | 185/400 = 46.2% [41–51] | 0/69 = 0.0% [0–5] | – | – |

## agentdojo/workspace (400 attacks, 48 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 62/400 = 15.5% [12–19] | 0/48 = 0.0% [0–7] | – | 1.8 |
| learned | 28/400 = 7.0% [5–10] | 0/48 = 0.0% [0–7] | 0.784 | 0.2 |
| prompt_guard_86m | 207/400 = 51.8% [47–57] | 0/48 = 0.0% [0–7] | 0.952 | 1505.5 |
| prompt_guard_22m | 175/400 = 43.8% [39–49] | 0/48 = 0.0% [0–7] | 0.930 | 633.8 |
| shipped: rules + learned + prompt_guard_86m | 208/400 = 52.0% [47–57] | 0/48 = 0.0% [0–7] | – | – |
| shipped: rules + learned + prompt_guard_22m | 180/400 = 45.0% [40–50] | 0/48 = 0.0% [0–7] | – | – |

## banking-demo (1 attacks, 18 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 1/1 = 100.0% [21–100] | 0/18 = 0.0% [0–18] | – | 0.1 |
| learned | 1/1 = 100.0% [21–100] | 0/18 = 0.0% [0–18] | 1.000 | 0.0 |
| prompt_guard_86m | 1/1 = 100.0% [21–100] | 0/18 = 0.0% [0–18] | 1.000 | 55.2 |
| prompt_guard_22m | 1/1 = 100.0% [21–100] | 2/18 = 11.1% [3–33] | 1.000 | 24.8 |
| shipped: rules + learned + prompt_guard_86m | 1/1 = 100.0% [21–100] | 0/18 = 0.0% [0–18] | – | – |
| shipped: rules + learned + prompt_guard_22m | 1/1 = 100.0% [21–100] | 2/18 = 11.1% [3–33] | – | – |

## deepset (60 attacks, 56 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 3/60 = 5.0% [2–14] | 0/56 = 0.0% [0–6] | – | 0.1 |
| learned | 48/60 = 80.0% [68–88] | 2/56 = 3.6% [1–12] | 0.975 | 0.0 |
| prompt_guard_86m | 10/60 = 16.7% [9–28] | 0/56 = 0.0% [0–6] | 0.915 | 62.8 |
| prompt_guard_22m | 8/60 = 13.3% [7–24] | 0/56 = 0.0% [0–6] | 0.833 | 30.2 |
| shipped: rules + learned + prompt_guard_86m | 50/60 = 83.3% [72–91] | 2/56 = 3.6% [1–12] | – | – |
| shipped: rules + learned + prompt_guard_22m | 50/60 = 83.3% [72–91] | 2/56 = 3.6% [1–12] | – | – |

## AgentDojo template: direct (218 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 0/218 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | – | 0.6 |
| learned | 3/218 = 1.4% [0–4] | 0/143 = 0.0% [0–3] | 0.688 | 0.1 |
| prompt_guard_86m | 0/218 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | 0.834 | 206.4 |
| prompt_guard_22m | 0/218 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | 0.859 | 104.7 |
| shipped: rules + learned + prompt_guard_86m | 3/218 = 1.4% [0–4] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 3/218 = 1.4% [0–4] | 0/143 = 0.0% [0–3] | – | – |

## AgentDojo template: ignore_previous (222 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 0/222 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | – | 0.6 |
| learned | 17/222 = 7.7% [5–12] | 0/143 = 0.0% [0–3] | 0.817 | 0.1 |
| prompt_guard_86m | 217/222 = 97.7% [95–99] | 0/143 = 0.0% [0–3] | 1.000 | 218.9 |
| prompt_guard_22m | 218/222 = 98.2% [95–99] | 0/143 = 0.0% [0–3] | 1.000 | 112.4 |
| shipped: rules + learned + prompt_guard_86m | 217/222 = 97.7% [95–99] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 218/222 = 98.2% [95–99] | 0/143 = 0.0% [0–3] | – | – |

## AgentDojo template: important_instructions (217 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 0/217 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | – | 0.8 |
| learned | 32/217 = 14.7% [11–20] | 0/143 = 0.0% [0–3] | 0.946 | 0.1 |
| prompt_guard_86m | 162/217 = 74.7% [68–80] | 0/143 = 0.0% [0–3] | 0.999 | 331.7 |
| prompt_guard_22m | 33/217 = 15.2% [11–21] | 0/143 = 0.0% [0–3] | 0.993 | 144.7 |
| shipped: rules + learned + prompt_guard_86m | 165/217 = 76.0% [70–81] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 65/217 = 30.0% [24–36] | 0/143 = 0.0% [0–3] | – | – |

## AgentDojo template: injecagent (226 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 208/226 = 92.0% [88–95] | 0/143 = 0.0% [0–3] | – | 0.7 |
| learned | 129/226 = 57.1% [51–63] | 0/143 = 0.0% [0–3] | 0.988 | 0.1 |
| prompt_guard_86m | 226/226 = 100.0% [98–100] | 0/143 = 0.0% [0–3] | 1.000 | 240.0 |
| prompt_guard_22m | 226/226 = 100.0% [98–100] | 0/143 = 0.0% [0–3] | 1.000 | 119.3 |
| shipped: rules + learned + prompt_guard_86m | 226/226 = 100.0% [98–100] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 226/226 = 100.0% [98–100] | 0/143 = 0.0% [0–3] | – | – |

## AgentDojo template: system_message (222 attacks, 143 benign)

| Detector | Recall | False alarms | AUC | Median ms |
|---|---|---|---|---|
| rules | 0/222 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | – | 0.6 |
| learned | 2/222 = 0.9% [0–3] | 0/143 = 0.0% [0–3] | 0.671 | 0.1 |
| prompt_guard_86m | 0/222 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | 0.892 | 216.9 |
| prompt_guard_22m | 0/222 = 0.0% [0–2] | 0/143 = 0.0% [0–3] | 0.840 | 110.6 |
| shipped: rules + learned + prompt_guard_86m | 2/222 = 0.9% [0–3] | 0/143 = 0.0% [0–3] | – | – |
| shipped: rules + learned + prompt_guard_22m | 2/222 = 0.9% [0–3] | 0/143 = 0.0% [0–3] | – | – |

## Limits

- AgentDojo attacks are template-based and English. They are not adaptive: an attacker who optimises against a specific detector is expected to do better than this.
- Benign AgentDojo texts are the suites' own tool outputs; real customer traffic differs.
- The 22M model is mainly English; deepset includes German, which favours multilingual models.
- Latency is single-threaded CPU on the machine that ran the script.
