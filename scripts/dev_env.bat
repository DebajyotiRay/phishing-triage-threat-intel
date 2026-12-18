@echo off
REM Keeps Conda packages, pip cache, model caches and temp files on drive E:
REM Usage (Anaconda Prompt, from the project folder):  scripts\dev_env.bat
set "CONDA_PKGS_DIRS=E:\conda_pkgs"
set "PIP_CACHE_DIR=E:\pip_cache"
set "HF_HOME=E:\hf_cache"
set "TEMP=E:\tmp"
set "TMP=E:\tmp"
for %%D in (E:\conda_pkgs E:\pip_cache E:\hf_cache E:\tmp E:\envs) do if not exist "%%D" mkdir "%%D"
if exist "E:\envs\phishing-triage\python.exe" (
  call conda activate "E:\envs\phishing-triage"
  echo Environment active: E:\envs\phishing-triage
) else (
  echo Environment not created yet. Run this once:
  echo   conda create --prefix E:\envs\phishing-triage python=3.12 -y
  echo then run scripts\dev_env.bat again.
)
