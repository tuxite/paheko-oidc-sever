<?php
return <<<HTML
<!DOCTYPE html>
<html lang="fr" data-theme="dark">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{$title}</title>
    <meta name="author" content="Association Francaise des Capitaines de Navires">
    <link rel=icon href=./static/favicon.png sizes="16x16" type="image/png">
    <link rel=icon href=./static/favicon32.png sizes="32x32" type="image/png">
    <link rel=icon href=./static/favicon64.png sizes="64x64" type="image/png">
    <!-- Pico CSS -->
    <link rel="stylesheet" href="./static/pico.min.css">
</head>
<body>
<main class="container">
    <article>
        <h1>{$title}</h1>
        <p>{$message}</p>
        <footer>
            <button onclick="history.back()">Back</button>
        </footer>
    </article>
</main>
</body>
</html>
HTML;
