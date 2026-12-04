
const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
app.disable("x-powered-by");
app.set("trust proxy", 1);

const DB_FILE = process.env.DB_FILE || path.join(__dirname, "db.json");
const FRONTEND_DIR = path.join(__dirname, "../frontend");

// ======================================
// 1. CONFIGURAÇÕES DO SERVIDOR
// ======================================

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "same-origin");

    if (["POST", "PATCH", "DELETE"].includes(req.method) && req.headers.origin) {
        let origem;
        try {
            origem = new URL(req.headers.origin).origin;
        } catch {
            return res.status(403).json({ erro: "Origem da requisição inválida." });
        }

        const origemEsperada = `${req.protocol}://${req.get("host")}`;
        if (origem !== origemEsperada) {
            return res.status(403).json({ erro: "Origem da requisição não autorizada." });
        }
    }

    return next();
});

// ======================================
// 2. BANCO DE DADOS JSON
// ======================================

function criarBancoVazio() {
    return {
        usuarios: [],
        pacientes: [],
        triagens: [],
        consultas: [],
        chamadasTV: [],
        estoque: []
    };
}

function readDB() {
    if (!fs.existsSync(DB_FILE)) {
        const banco = criarBancoVazio();
        writeDB(banco);
        return banco;
    }

    const conteudo = fs.readFileSync(DB_FILE, "utf8").trim();

    if (!conteudo) {
        const banco = criarBancoVazio();
        writeDB(banco);
        return banco;
    }

    const db = JSON.parse(conteudo);

    db.usuarios ??= [];
    db.pacientes ??= [];
    db.triagens ??= [];
    db.consultas ??= [];
    db.chamadasTV ??= [];
    db.estoque ??= [];

    let senhasMigradas = false;
    db.usuarios.forEach(usuario => {
        if (usuario && typeof usuario.senha === "string") {
            usuario.senhaHash = criarHashSenha(usuario.senha);
            delete usuario.senha;
            senhasMigradas = true;
        }
    });
    if (senhasMigradas) writeDB(db);

    return db;
}

function writeDB(db) {
    fs.writeFileSync(
        DB_FILE,
        JSON.stringify(db, null, 2),
        "utf8"
    );
}

function texto(valor) {
    return typeof valor === "string" ? valor.trim() : "";
}

function criarHashSenha(senha) {
    const salt = crypto.randomBytes(16);
    const hash = crypto.scryptSync(senha, salt, 64);
    return `${salt.toString("hex")}:${hash.toString("hex")}`;
}

function validarSenha(usuario, senha) {
    if (typeof usuario.senhaHash === "string") {
        const [saltHex, hashHex] = usuario.senhaHash.split(":");
        if (!saltHex || !hashHex) return false;

        const salt = Buffer.from(saltHex, "hex");
        const hashArmazenado = Buffer.from(hashHex, "hex");
        if (salt.length !== 16 || hashArmazenado.length !== 64) return false;
        const hashInformado = crypto.scryptSync(senha, salt, hashArmazenado.length);
        return hashArmazenado.length === hashInformado.length &&
            crypto.timingSafeEqual(hashArmazenado, hashInformado);
    }

    if (usuario.senha !== senha) return false;

    usuario.senhaHash = criarHashSenha(senha);
    delete usuario.senha;
    return true;
}

app.use(express.static(FRONTEND_DIR));

function responderErro(res, erro, mensagem) {
    console.error(mensagem, erro);

    return res.status(500).json({
        erro: mensagem
    });
}

// ======================================
// 3. PÁGINA INICIAL
// ======================================

app.get("/", (req, res) => {
    res.sendFile(path.join(FRONTEND_DIR, "index.html"));
});

// ======================================
// 4. CADASTRAR USUÁRIO
// ======================================

app.post("/usuarios", (req, res) => {
    try {
        const usuario = texto(req.body.usuario);
        const senha = typeof req.body.senha === "string"
            ? req.body.senha
            : "";
        const tipo = texto(req.body.tipo);

        if (!usuario || senha.length < 8 || !tipo) {
            return res.status(400).json({
                erro: "Informe usuário, setor e senha com pelo menos 8 caracteres."
            });
        }

        const setoresValidos = [
            "atendimento",
            "triagem",
            "medico",
            "almoxarifado"
        ];

        if (!setoresValidos.includes(tipo)) {
            return res.status(400).json({
                erro: "Setor inválido."
            });
        }

        const db = readDB();

        const existente = db.usuarios.find(
            u => texto(u.usuario).toLowerCase() === usuario.toLowerCase()
        );

        if (existente) {
            return res.status(409).json({
                erro: "Esse usuário já está cadastrado."
            });
        }

        const novoUsuario = {
            id: Date.now(),
            usuario,
            senhaHash: criarHashSenha(senha),
            tipo
        };

        db.usuarios.push(novoUsuario);
        writeDB(db);

        return res.status(201).json({
            mensagem: "Usuário cadastrado com sucesso.",
            usuario: {
                id: novoUsuario.id,
                usuario: novoUsuario.usuario,
                tipo: novoUsuario.tipo
            }
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao cadastrar usuário."
        );
    }
});

// ======================================
// 5. LISTAR USUÁRIOS
// ======================================

app.get("/usuarios", (req, res) => {
    try {
        const db = readDB();

        const usuarios = db.usuarios.map(
            ({ senha, senhaHash, ...usuario }) => usuario
        );

        return res.json(usuarios);
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao consultar usuários."
        );
    }
});

// ======================================
// 6. LOGIN
// ======================================

app.post("/login", (req, res) => {
    try {
        const usuario = texto(req.body.usuario);
        const senha = typeof req.body.senha === "string"
            ? req.body.senha
            : "";

        if (!usuario || !senha) {
            return res.status(400).json({
                erro: "Informe usuário e senha."
            });
        }

        const db = readDB();

        const encontrado = db.usuarios.find(
            u => texto(u.usuario).toLowerCase() === usuario.toLowerCase()
        );
        const senhaLegada = encontrado && typeof encontrado.senha === "string";

        if (!encontrado || !validarSenha(encontrado, senha)) {
            return res.status(401).json({
                erro: "Usuário ou senha inválidos."
            });
        }

        if (senhaLegada) writeDB(db);

        return res.json({
            id: encontrado.id,
            usuario: encontrado.usuario,
            tipo: encontrado.tipo
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao realizar login."
        );
    }
});

// ======================================
// 7. REGISTRAR PACIENTE
// ======================================

app.post("/atendimento", (req, res) => {
    try {
        const nome = texto(req.body.nome);
        const telefone = texto(req.body.telefone);
        const cpf = texto(req.body.cpf);
        const tipo = texto(req.body.tipo);

        if (!nome || !telefone || !cpf || !tipo) {
            return res.status(400).json({
                erro: "Preencha nome, telefone, CPF e tipo de atendimento."
            });
        }

        if (!["Convênio", "Particular"].includes(tipo)) {
            return res.status(400).json({
                erro: "Selecione um tipo de atendimento válido."
            });
        }

        const db = readDB();

        const cpfLimpo = cpf.replace(/\D/g, "");
        if (cpfLimpo.length !== 11) {
            return res.status(400).json({
                erro: "O CPF deve possuir 11 números."
            });
        }

        const cpfExiste = db.pacientes.some(
            p => String(p.cpf || "").replace(/\D/g, "") === cpfLimpo
        );

        if (cpfExiste) {
            return res.status(409).json({
                erro: "Já existe um paciente cadastrado com esse CPF."
            });
        }

        const paciente = {
            id: Date.now(),
            nome,
            telefone,
            cpf,
            tipo,
            status: "aguardando_triagem",
            sintomas: "",
            temperatura: null,
            alergia: "",
            observacao: "",
            risco: "",
            diagnostico: "",
            observacaoMedica: "",
            conduta: "",
            createdAt: new Date().toISOString()
        };

        db.pacientes.push(paciente);
        writeDB(db);

        return res.status(201).json({
            mensagem: "Paciente registrado com sucesso.",
            paciente
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao registrar paciente."
        );
    }
});

// ======================================
// 8. LISTAR PACIENTES DA TRIAGEM
// ======================================

app.get("/pacientes-triagem", (req, res) => {
    try {
        const db = readDB();

        // Exibe pacientes ainda não atendidos.
        // Inclui quem está aguardando triagem ou médico,
        // para permitir visualizar os dados e chamar na TV.
        const pacientes = db.pacientes.filter(
            paciente =>
                paciente.status !== "atendido" &&
                paciente.status !== "cancelado" &&
                paciente.status !== "alta" &&
                paciente.status !== "internado"
        );

        return res.json(pacientes);
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao buscar pacientes da triagem."
        );
    }
});

// ======================================
// 9. CLASSIFICAÇÃO INICIAL
// ======================================

function calcularRisco(sintomas, temperatura) {
    // Classificação simplificada para demonstração do projeto.
    // Não deve ser usada para decisões clínicas reais.

    const sintoma = texto(sintomas).toLowerCase();

    const sinaisGraves = [
        "infarto",
        "avc",
        "convulsao",
        "hemorragia",
        "falta de ar",
        "dor no peito"
    ];

    const sinaisModerados = [
        "febre",
        "vomito",
        "diarreia"
    ];

    if (sinaisGraves.includes(sintoma) || temperatura >= 39) {
        return "vermelho";
    }

    if (
        temperatura >= 37.5 ||
        sinaisModerados.includes(sintoma) ||
        sintoma === "tosse"
    ) {
        return "amarelo";
    }

    if (temperatura < 36) {
        return "azul";
    }

    return "verde";
}

app.post("/triagem", (req, res) => {
    try {
        const db = readDB();

        const pacienteId = Number(req.body.pacienteId);
        const sintomas = texto(req.body.sintomas || req.body.sintoma);
        const temperatura = Number(req.body.temperatura);
        const alergia = texto(req.body.alergia);
        const observacao = texto(req.body.observacao);

        if (!pacienteId || !Number.isFinite(pacienteId)) {
            return res.status(400).json({
                erro: "Selecione um paciente válido."
            });
        }

        if (!sintomas) {
            return res.status(400).json({
                erro: "Selecione o sintoma principal."
            });
        }

        if (
            req.body.temperatura === "" ||
            req.body.temperatura === undefined ||
            !Number.isFinite(temperatura) ||
            temperatura < 0 ||
            temperatura > 41
        ) {
            return res.status(400).json({
                erro: "Informe uma temperatura entre 0 °C e 41 °C."
            });
        }

        const paciente = db.pacientes.find(
            p => Number(p.id) === pacienteId
        );

        if (!paciente) {
            return res.status(404).json({
                erro: "Paciente não encontrado."
            });
        }

        if (
            paciente.status === "atendido" ||
            paciente.status === "cancelado"
        ) {
            return res.status(409).json({
                erro: "Esse paciente não está mais aguardando atendimento."
            });
        }

        const risco = calcularRisco(sintomas, temperatura);

        const triagem = {
            id: Date.now(),
            pacienteId: paciente.id,
            pacienteNome: paciente.nome,
            cpf: paciente.cpf,
            sintomas,
            temperatura,
            alergia,
            observacao,
            risco,
            status: "aguardando_medico",
            data: new Date().toISOString()
        };

        // Atualiza o paciente original.
        paciente.sintomas = sintomas;
        paciente.temperatura = temperatura;
        paciente.alergia = alergia;
        paciente.observacao = observacao;
        paciente.risco = risco;
        paciente.status = "aguardando_medico";

        db.triagens.push(triagem);
        writeDB(db);

        return res.status(201).json({
            mensagem: "Triagem salva com sucesso.",
            triagem,
            paciente
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao salvar a triagem."
        );
    }
});

// ======================================
// 10. LISTAR TRIAGENS
// ======================================

app.get("/triagens", (req, res) => {
    try {
        const db = readDB();
        return res.json(db.triagens);
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao consultar triagens."
        );
    }
});

// ======================================
// 11. PACIENTES AGUARDANDO O MÉDICO
// ======================================

app.get("/pacientes-medico", (req, res) => {
    try {
        const db = readDB();

        const pacientes = db.pacientes.filter(
            paciente => paciente.status === "aguardando_medico"
        );

        return res.json(pacientes);
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao buscar pacientes para o médico."
        );
    }
});

// ======================================
// 12. LISTA DE MEDICAÇÕES
// ======================================

app.get("/lista-medicacoes", (req, res) => {
    return res.json([
        "Dipirona",
        "Paracetamol",
        "Ibuprofeno",
        "Amoxicilina",
        "Azitromicina",
        "Loratadina",
        "Omeprazol",
        "Buscopan",
        "Dramin",
        "Soro fisiológico"
    ]);
});

// ======================================
// 13. SALVAR CONSULTA MÉDICA
// ======================================

app.post("/consulta", (req, res) => {
    try {
        const db = readDB();

        const pacienteId = req.body.pacienteId
            ? Number(req.body.pacienteId)
            : null;

        const nomePaciente = texto(
            req.body.paciente || req.body.pacienteNome
        );

        const paciente = pacienteId
            ? db.pacientes.find(p => Number(p.id) === pacienteId)
            : db.pacientes.find(
                p => p.nome.toLowerCase() === nomePaciente.toLowerCase()
            );

        if (!paciente) {
            return res.status(404).json({
                erro: "Paciente não encontrado para a consulta."
            });
        }

        if (paciente.status !== "aguardando_medico") {
            return res.status(409).json({
                erro: "O paciente não está aguardando atendimento médico."
            });
        }

        const diagnostico = texto(req.body.diagnostico);
        const obs = texto(req.body.obs);

        if (!diagnostico) {
            return res.status(400).json({
                erro: "Informe o diagnóstico."
            });
        }

        if (
            req.body.medicamentos !== undefined &&
            !Array.isArray(req.body.medicamentos)
        ) {
            return res.status(400).json({
                erro: "A lista de medicamentos informada é inválida."
            });
        }

        if (
            req.body.medicamentos === undefined &&
            texto(req.body.medicacao)
        ) {
            return res.status(400).json({
                erro: "Atualize a tela do médico para selecionar medicamentos do estoque e informar as quantidades."
            });
        }

        const itensInformados = req.body.medicamentos || [];
        if (itensInformados.length > 20) {
            return res.status(400).json({
                erro: "Informe no máximo 20 medicamentos por consulta."
            });
        }

        const quantidadesPorId = new Map();
        for (const item of itensInformados) {
            const estoqueId = Number(item && item.estoqueId);
            const quantidade = Number(item && item.quantidade);

            if (
                !Number.isSafeInteger(estoqueId) ||
                estoqueId <= 0 ||
                !Number.isSafeInteger(quantidade) ||
                quantidade <= 0
            ) {
                return res.status(400).json({
                    erro: "Cada medicamento precisa ter um item válido do estoque e uma quantidade inteira positiva."
                });
            }

            const total = (quantidadesPorId.get(estoqueId) || 0) + quantidade;
            if (!Number.isSafeInteger(total)) {
                return res.status(400).json({
                    erro: "A quantidade informada é inválida."
                });
            }
            quantidadesPorId.set(estoqueId, total);
        }

        const medicamentos = [];
        for (const [estoqueId, quantidade] of quantidadesPorId) {
            const itemEstoque = db.estoque.find(
                item => Number(item.id) === estoqueId
            );

            if (!itemEstoque) {
                return res.status(404).json({
                    erro: "Um dos medicamentos selecionados não existe mais no estoque. Atualize a lista."
                });
            }

            if (
                !Number.isSafeInteger(itemEstoque.quantidade) ||
                itemEstoque.quantidade < quantidade
            ) {
                return res.status(409).json({
                    erro: `Estoque insuficiente para ${itemEstoque.nome}. Disponível: ${itemEstoque.quantidade || 0} ${itemEstoque.unidade}.`
                });
            }

            medicamentos.push({
                estoqueId: itemEstoque.id,
                nome: itemEstoque.nome,
                quantidade,
                unidade: itemEstoque.unidade
            });
        }

        const medicacao = medicamentos
            .map(item => item.nome)
            .join(", ");
        const consulta = {
            id: Date.now(),
            pacienteId: paciente.id,
            paciente: paciente.nome,
            diagnostico,
            medicacao,
            medicamentos,
            obs,
            createdAt: new Date().toISOString()
        };

        medicamentos.forEach(item => {
            const itemEstoque = db.estoque.find(
                estoque => Number(estoque.id) === Number(item.estoqueId)
            );
            itemEstoque.quantidade -= item.quantidade;
        });

        db.consultas.push(consulta);

        paciente.diagnostico = diagnostico;
        paciente.observacaoMedica = obs;
        paciente.conduta = medicacao;
        paciente.status = "atendido";

        writeDB(db);

        return res.status(201).json({
            mensagem: medicamentos.length
                ? "Consulta salva e estoque atualizado com os medicamentos utilizados."
                : "Consulta salva sem consumo de medicamentos do estoque.",
            consulta
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao salvar consulta médica."
        );
    }
});

// ======================================
// 14. DEFINIR ALTA OU INTERNAÇÃO
// ======================================

app.patch("/pacientes/:id/status", (req, res) => {
    try {
        const pacienteId = Number(req.params.id);
        const status = texto(req.body.status);

        if (!Number.isSafeInteger(pacienteId) || pacienteId <= 0) {
            return res.status(400).json({
                erro: "Informe um paciente válido."
            });
        }

        if (!["alta", "internado"].includes(status)) {
            return res.status(400).json({
                erro: "Selecione alta ou internação."
            });
        }

        const db = readDB();
        const paciente = db.pacientes.find(
            item => Number(item.id) === pacienteId
        );

        if (!paciente) {
            return res.status(404).json({
                erro: "Paciente não encontrado."
            });
        }

        if (!["aguardando_medico", "atendido"].includes(paciente.status)) {
            return res.status(409).json({
                erro: "O paciente não está disponível para alta ou internação."
            });
        }

        paciente.status = status;
        paciente.dataConduta = new Date().toISOString();
        writeDB(db);

        return res.json({
            mensagem: status === "alta"
                ? "Alta registrada com sucesso."
                : "Internação registrada com sucesso.",
            paciente
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao atualizar a situação do paciente."
        );
    }
});

// ======================================
// 15. LISTAR CONSULTAS
// ======================================

app.get("/medicacoes", (req, res) => {
    try {
        const db = readDB();
        return res.json(db.consultas);
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao consultar registros médicos."
        );
    }
});

// ======================================
// 15. CHAMAR PACIENTE NA TV
// ======================================

app.post("/tv/chamada", (req, res) => {
    try {
        const db = readDB();

        const pacienteId = Number(req.body.pacienteId);

        if (!pacienteId || !Number.isFinite(pacienteId)) {
            return res.status(400).json({
                erro: "Informe um paciente válido para a chamada."
            });
        }

        const paciente = db.pacientes.find(
            p => Number(p.id) === pacienteId
        );

        if (!paciente) {
            return res.status(404).json({
                erro: "Paciente não encontrado."
            });
        }

        const chamada = {
            id: Date.now(),
            pacienteId: paciente.id,
            paciente: paciente.nome,
            localTipo: texto(req.body.localTipo) || "GUICHÊ",
            localNumero: texto(req.body.localNumero) || "1",
            data: new Date().toISOString()
        };

        db.chamadasTV.push(chamada);

        // Mantém somente as últimas 50 chamadas.
        db.chamadasTV = db.chamadasTV.slice(-50);

        writeDB(db);

        return res.status(201).json({
            mensagem: "Chamada enviada para a TV.",
            chamada
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao chamar paciente na TV."
        );
    }
});

// ======================================
// 16. CONSULTAR CHAMADAS DA TV
// ======================================

app.get("/tv/chamada", (req, res) => {
    try {
        const db = readDB();

        const historico = [...db.chamadasTV].reverse();

        return res.json({
            chamada: historico[0] || null,
            historico
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao consultar chamadas da TV."
        );
    }
});

app.delete("/tv/chamada/paciente/:pacienteId", (req, res) => {
    try {
        const pacienteId = Number(req.params.pacienteId);

        if (!Number.isSafeInteger(pacienteId) || pacienteId <= 0) {
            return res.status(400).json({
                erro: "Informe um paciente válido."
            });
        }

        const db = readDB();
        const totalAnterior = db.chamadasTV.length;
        db.chamadasTV = db.chamadasTV.filter(
            chamada => Number(chamada.pacienteId) !== pacienteId
        );
        const removidas = totalAnterior - db.chamadasTV.length;

        if (removidas > 0) {
            writeDB(db);
        }

        return res.json({
            mensagem: removidas
                ? `${removidas} chamada(s) removida(s) da TV.`
                : "Não havia chamadas desse paciente na TV.",
            removidas
        });
    } catch (erro) {
        return responderErro(
            res,
            erro,
            "Erro ao remover as chamadas da TV."
        );
    }
});

// ======================================
// 17. CONTROLE DE ESTOQUE
// ======================================

app.get("/estoque", (req, res) => {
    try {
        return res.json(readDB().estoque);
    } catch (erro) {
        return responderErro(res, erro, "Erro ao consultar o estoque.");
    }
});

app.post("/estoque", (req, res) => {
    try {
        const nome = texto(req.body.nome);
        const unidade = texto(req.body.unidade);
        const categoria = texto(req.body.categoria);
        const quantidade = Number(req.body.quantidade);

        if (!nome || !unidade || !categoria ||
            !Number.isInteger(quantidade) || quantidade <= 0) {
            return res.status(400).json({
                erro: "Informe nome, unidade, categoria e quantidade positiva."
            });
        }

        const db = readDB();
        const existente = db.estoque.find(
            item => item.nome.toLowerCase() === nome.toLowerCase()
        );

        if (existente) {
            return res.status(409).json({
                erro: "Esse medicamento já existe no estoque."
            });
        }

        const medicamento = {
            id: Date.now(),
            nome,
            quantidade,
            unidade,
            categoria,
            createdAt: new Date().toISOString()
        };

        db.estoque.push(medicamento);
        writeDB(db);

        return res.status(201).json({
            mensagem: "Medicamento incluído no estoque.",
            medicamento
        });
    } catch (erro) {
        return responderErro(res, erro, "Erro ao incluir medicamento.");
    }
});

app.patch("/estoque/:id", (req, res) => {
    try {
        const id = Number(req.params.id);
        const quantidade = Number(req.body.quantidade);

        if (!Number.isInteger(id) ||
            !Number.isInteger(quantidade) ||
            quantidade === 0) {
            return res.status(400).json({
                erro: "Informe um medicamento e uma alteração inteira diferente de zero."
            });
        }

        const db = readDB();
        const medicamento = db.estoque.find(item => item.id === id);

        if (!medicamento) {
            return res.status(404).json({
                erro: "Medicamento não encontrado."
            });
        }

        const novaQuantidade = medicamento.quantidade + quantidade;

        if (novaQuantidade < 0) {
            return res.status(400).json({
                erro: "A quantidade não pode ficar negativa."
            });
        }

        medicamento.quantidade = novaQuantidade;
        writeDB(db);

        return res.json({
            mensagem: "Estoque atualizado.",
            medicamento
        });
    } catch (erro) {
        return responderErro(res, erro, "Erro ao atualizar o estoque.");
    }
});

app.delete("/estoque/:id", (req, res) => {
    try {
        const id = Number(req.params.id);

        if (!Number.isInteger(id)) {
            return res.status(400).json({
                erro: "Informe um medicamento válido."
            });
        }

        const db = readDB();
        const indice = db.estoque.findIndex(item => item.id === id);

        if (indice === -1) {
            return res.status(404).json({
                erro: "Medicamento não encontrado."
            });
        }

        const [medicamento] = db.estoque.splice(indice, 1);
        writeDB(db);

        return res.json({
            mensagem: "Medicamento removido do estoque.",
            medicamento
        });
    } catch (erro) {
        return responderErro(res, erro, "Erro ao remover medicamento.");
    }
});

// ======================================
// 18. ROTA NÃO ENCONTRADA — SEMPRE JSON
// ======================================

app.use("/api", (req, res) => {
    return res.status(404).json({
        erro: "Rota da API não encontrada."
    });
});

app.use((req, res) => {
    return res.status(404).json({
        erro: `Rota não encontrada: ${req.method} ${req.originalUrl}`
    });
});

// ======================================
// 19. TRATAMENTO DE ERROS DO EXPRESS
// ======================================

app.use((erro, req, res, next) => {
    console.error("Erro no servidor:", erro);

    if (res.headersSent) {
        return next(erro);
    }

    if (erro instanceof SyntaxError && erro.status === 400 && "body" in erro) {
        return res.status(400).json({
            erro: "O JSON enviado na requisição é inválido."
        });
    }

    return res.status(500).json({
        erro: "Erro interno no servidor."
    });
});

// ======================================
// 20. INICIAR SERVIDOR
// ======================================

if (require.main === module) {
    app.listen(PORT, "0.0.0.0", () => {
        console.log(
            `Hospital Vida Plenna rodando em http://localhost:${PORT}`
        );
    });
}

module.exports = app;
