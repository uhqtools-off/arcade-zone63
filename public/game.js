
const params = new URLSearchParams(location.search);
const gameId = params.get("id");

const container = document.getElementById("gameContainer");
const title = document.getElementById("gameTitle");
const description = document.getElementById("gameDescription");

let gameFrame;

async function loadGame() {
    if (!gameId) {
        showError("Aucun jeu sélectionné.");
        return;
    }

    try {
        const response = await fetch(
            `/api/games/${encodeURIComponent(gameId)}`
        );

        if (!response.ok) {
            throw new Error("Jeu introuvable ou en maintenance.");
        }

        const game = await response.json();

        title.textContent = game.name;
        description.textContent = game.description || "";

        const source = `
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="UTF-8">
                <meta name="viewport"
                      content="width=device-width, initial-scale=1">
                <style>
                    ${game.css || ""}
                </style>
            </head>
            <body>
                ${game.html}
                <script>
                    ${game.js || ""}
                <\/script>
            </body>
            </html>
        `;

        gameFrame = document.createElement("iframe");

        // Jeux personnalisés isolés du site principal.
        gameFrame.setAttribute("sandbox", "allow-scripts");
        gameFrame.title = game.name;
        gameFrame.srcdoc = source;

        container.replaceChildren(gameFrame);

    } catch (error) {
        showError(error.message);
    }
}

function showError(message) {
    container.innerHTML = "";

    const text = document.createElement("p");
    text.textContent = message;
    text.style.padding = "40px";
    text.style.textAlign = "center";
    text.style.color = "white";

    container.appendChild(text);
}

document.getElementById("fullscreenButton")
    .addEventListener("click", () => {
        if (gameFrame) {
            gameFrame.requestFullscreen().catch(console.error);
        }
    });

loadGame();
