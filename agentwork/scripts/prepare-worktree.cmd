@echo off
rem Prepare a NOS worktree using only tracked project content.
setlocal
set "WT=%~1"
if "%WT%"=="" set "WT=%CD%"
git -C "%WT%" rev-parse --is-inside-work-tree >nul || exit /b 1
echo prepare-worktree: tracked worktree ready
