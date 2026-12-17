@echo off
rem Run the CI checks in the build container.
rem   _start.bat              all checks (fmt clippy test coverage deny release)
rem   _start.bat test deny    only these stages
rem   _start.bat windows      experimental Windows .exe via MinGW
rem Results: ci-report\summary.txt (and one log per stage), binaries in dist\.
cd /d "%~dp0"
set STAGES=%*
if "%STAGES%"=="" set STAGES=all
docker run --rm -it ^
  -v "%cd%":/src ^
  -v hashwarden_target:/cache/target ^
  -v hashwarden_cargo_registry:/usr/local/cargo/registry ^
  -v hashwarden_cargo_git:/usr/local/cargo/git ^
  hashwarden_build bash -c "tr -d '\r' < /src/docker/ci.sh > /tmp/ci.sh && bash /tmp/ci.sh %STAGES%"
