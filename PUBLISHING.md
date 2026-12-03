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


## v1.3.0rc1 preview

This release candidate is committed to GitHub for testing only. Do not create a GitHub Release until Windows traceroute, Textual UI, and CI have been validated. Publishing a GitHub Release triggers the PyPI workflow automatically.

Esta versión candidata está disponible únicamente en GitHub para pruebas. No crees una Release hasta validar traceroute en Windows, Textual y CI. Publicar una Release en GitHub activa automáticamente el workflow de PyPI.
