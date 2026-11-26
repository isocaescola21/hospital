document.addEventListener("keydown", evento => {
    const atalhoAtendimento =
        evento.ctrlKey &&
        evento.altKey &&
        !evento.metaKey &&
        !evento.repeat &&
        evento.code === "KeyA";

    if (!atalhoAtendimento) return;

    evento.preventDefault();

    if (window.location.pathname.toLowerCase().endsWith("/atendimento.html")) {
        const campoNome = document.getElementById("nome");
        if (campoNome) campoNome.focus();
        return;
    }

    window.location.assign(new URL("atendimento.html", document.baseURI).href);
});
