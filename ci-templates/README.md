# GitHub Actions Workflow Templates

These workflow files are stored in `ci-templates/` so GitHub Apps without the `workflows` permission can push commits cleanly.

To activate CI/CD and automated scanning on your GitHub repository, copy both files into `.github/workflows/` on a new branch and open a Pull Request:

```bash
mkdir -p .github/workflows
cp ci-templates/ci-deploy-pages.yml .github/workflows/
cp ci-templates/vulnlens-repo-scan.yml .github/workflows/
```
