# Streamlit Community Cloud Deployment

1. Push the project to a public GitHub repository with `app.py` and `requirements.txt` in the repository root.
2. Sign in at https://share.streamlit.io using GitHub and authorize access to the repository.
3. Choose **Create app** → **Yup, I have an app**.
4. Select repository, branch `main`, and main file path `app.py`.
5. Open **Advanced settings** and choose Python `3.14` to match local development.
6. Deploy. Streamlit Community Cloud will provide a shareable `*.streamlit.app` URL.
7. Open the resulting URL in a private/incognito window to confirm the public viewer experience.

Do not add secrets: the prototype requires no API keys or credentials.
