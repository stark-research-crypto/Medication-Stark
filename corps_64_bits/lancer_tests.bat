@echo off
rem Lance les 5 types de tests de ce dossier (Windows). Usage : lancer_tests.bat
cd /d "%~dp0"
for %%f in (tests\type1_*.py tests\type2_*.py tests\type3_*.py tests\type4_*.py tests\type5_*.py) do (
  echo == %%f
  python "%%f" || exit /b 1
)
