<?php
return <<<HTML
<!DOCTYPE html>
<html lang="fr" data-theme="dark">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AFCAN - Connexion</title>
    <meta name="author" content="Association Francaise des Capitaines de Navires">
    <link rel=icon href=./static/favicon.png sizes="16x16" type="image/png">
    <link rel=icon href=./static/favicon32.png sizes="32x32" type="image/png">
    <link rel=icon href=./static/favicon64.png sizes="64x64" type="image/png">
    <!-- Pico CSS -->
    <link rel="stylesheet" href="./static/pico.min.css">
    <style>
        body {
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            /* background-color: #011638; */
        }
        .logo {
            text-align: center;
            margin-bottom: 1.5rem;
        }
        .logo img {
            max-width: 150px;
            height: auto;
        }
        footer {
            text-align: center;

        }
    </style>
</head>
<body>
    <article>
        <div class="logo">
            <!-- Remplacez le lien par votre logo -->
            <img src="./static/logo.webp" alt="Logo">
        </div>
        <form method="post" action="/authorize">
            <input type="hidden" name="csrf_token" value="{$_SESSION['csrf_token']}">
            <fieldset>
                <label for="email">
                    Email
                    <input type="email" id="email" name="email" placeholder="votre@email.com" aria-label="Email" autocomplete="email" required>
                </label>
                <label for="password">
                    Mot de passe
                    <input type="password" id="password" name="password" placeholder="••••••••" aria-label="Password" required>
                </label>
                <button type="submit" class="primary">Se connecter</button>
            </fieldset>
        </form>
        <footer><small>{$version}</small></footer>
    </article>
</body>
</html>
HTML;
