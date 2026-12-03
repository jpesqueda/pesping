# Publishing pesping / Publicar pesping

## English

### Validation
```powershell
py -m pip install --upgrade build twine pytest
py -m pip install -e ".[excel]"
py -m pytest -q
py -m build
py -m twine check dist/*
```

### Publish on PyPI using GitHub Actions
1. Verify CI is successful on `main` in https://github.com/jpesqueda/pesping/actions.
2. Configure a trusted publisher for `pesping` in https://pypi.org/manage/projects/ with owner `jpesqueda`, repository `pesping`, workflow `publish.yml`, and environment `pypi`.
3. Create an environment named `pypi` in GitHub **Settings → Environments**.
4. Create and publish a GitHub release tagged with the version in `pyproject.toml`, targeting the tested `main` commit.
5. Check the **Publish to PyPI** workflow result; only after success, install with `py -m pip install --upgrade pesping`.

Regular commits do **not** publish to PyPI. Never commit passwords or API tokens. Trusted Publishing uses GitHub OIDC. The version must be new on PyPI because uploaded distributions cannot be replaced.

## Español

### Validación
```powershell
py -m pip install --upgrade build twine pytest
py -m pip install -e ".[excel]"
py -m pytest -q
py -m build
py -m twine check dist/*
```

### Publicación automática
1. Confirma que las pruebas en https://github.com/jpesqueda/pesping/actions estén en verde.
2. Configura el Trusted Publisher de `pesping` en PyPI: owner `jpesqueda`, repo `pesping`, workflow `publish.yml`, environment `pypi`.
3. Crea el environment `pypi` en GitHub (**Settings → Environments**).
4. Publica una release en GitHub con el tag correspondiente a la versión de `pyproject.toml` apuntando a la versión probada de `main`.
5. Revisa el workflow **Publish to PyPI** y después instala con `py -m pip install --upgrade pesping`.

Los commits normales **no** publican en PyPI. No subas tokens ni contraseñas. PyPI no permite reemplazar archivos de una versión ya publicada.


## v1.3.0 preview

Stable release v1.3.0: confirm CI is successful before publishing a GitHub Release. Publishing triggers the PyPI workflow automatically.

Versión estable v1.3.0: confirma que CI esté en verde antes de publicar una Release en GitHub. Esto activa automáticamente el workflow de PyPI.
