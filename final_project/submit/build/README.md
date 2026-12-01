# Rebuilding the report PDF

From the `final_project` folder (needs `pip install reportlab pypdf` in any Python 3.12 environment;
the figure step uses the project `.venv`):

```bash
.venv/bin/python submit/build/make_figures.py . submit/build/fig
python3.12 submit/build/build_report.py . submit/build/fig submit/IT7075_Final_Project_Report.pdf "https://VIDEO-LINK"
```

The builder reads the hosted-model and integrated-agent numbers from `results/`, so re-run it after
`results/hosted_outputs_service.json` or `results/agent_transcript_integrated.json` change.
