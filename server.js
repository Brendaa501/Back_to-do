// ----------------- IMPORTAÇÕES -----------------
const express = require("express");    
const mysql = require("mysql2");       
const bcrypt = require("bcryptjs");    // Para criptografar senhas
const cors = require("cors");          // Permite conexões do frontend
const jwt = require("jsonwebtoken");   // Para gerar e verificar tokens JWT

const app = express();

// ----------------- CONFIGURAÇÃO -----------------
app.use(express.json()); // Permite receber JSON no corpo da requisição
app.use(cors({ origin: "http://localhost:19006" })); // Permite frontend Expo ou navegador

const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "123456",
  database: "to_do",
});

// Chave secreta do JWT (troque para algo seguro em produção)
const SECRET_KEY = "brenda123";

// ----------------- MIDDLEWARE JWT -----------------
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "Token não fornecido" });

  const token = authHeader.split(" ")[1]; // Pega só a parte depois de "Bearer "
  try {
    const decoded = jwt.verify(token, SECRET_KEY); // Verifica token
    req.user = decoded; // Salva dados do usuário na requisição
    next();
  } catch {
    res.status(401).json({ error: "Token inválido" });
  }
};

// ----------------- USUÁRIOS -----------------

// Registrar novo usuário
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;

  db.query("SELECT * FROM users WHERE email=?", [email], async (err, result) => {
    if (err) return res.status(500).json({ error: "Erro no servidor" });
    if (result.length > 0) return res.status(400).json({ error: "Email já cadastrado" });

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
      "INSERT INTO users (name,email,password) VALUES (?,?,?)",
      [name, email, hashedPassword],
      (err, result) => {
        if (err) return res.status(500).json({ error: "Erro ao cadastrar" });
        res.status(201).json({ message: "Usuário cadastrado!", user: { id: result.insertId, name, email } });
      }
    );
  });
});

// Login de usuário
app.post("/login", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM users WHERE email=?", [email], async (err, result) => {
    if (err) return res.status(500).json({ error: "Erro no servidor" });
    if (result.length === 0) return res.status(400).json({ error: "Usuário não encontrado" });

    const user = result[0];
    const validPass = await bcrypt.compare(password, user.password);
    if (!validPass) return res.status(401).json({ error: "Senha incorreta" });

    // Gera token JWT válido por 1 hora
    const token = jwt.sign({ id: user.id, name: user.name }, SECRET_KEY, { expiresIn: "1h" });

    res.json({ message: "Login OK", user: { id: user.id, name: user.name, email: user.email }, token });
  });
});

// ----------------- TAREFAS -----------------

// Listar todas as tarefas de um usuário (rota protegida)
app.get("/tasks/:user_id", authenticate, (req, res) => {
  const { user_id } = req.params;

  // Garante que o usuário só acesse suas próprias tarefas
  if (req.user.id != user_id) return res.status(403).json({ error: "Acesso negado" });

  db.query("SELECT * FROM tasks WHERE user_id=?", [user_id], (err, results) => {
    if (err) return res.status(500).json({ error: "Erro ao listar tarefas" });
    res.json(results);
  });
});

// Criar nova tarefa (rota protegida)
app.post("/tasks", authenticate, (req, res) => {
  const { user_id, text } = req.body;

  // Verifica se user_id corresponde ao usuário logado
  if (req.user.id != user_id) return res.status(403).json({ error: "Acesso negado" });

  if (typeof user_id !== "number" || !text || typeof text !== "string" || !text.trim()) {
    return res.status(400).json({ error: "user_id e text são obrigatórios" });
  }

  db.query("INSERT INTO tasks (user_id,text) VALUES (?,?)", [user_id, text], (err, result) => {
    if (err) return res.status(500).json({ error: "Erro ao criar tarefa", details: err });
    res.status(201).json({ message: "Tarefa criada!", task: { id: result.insertId, user_id, text, done: false } });
  });
});

// Atualizar tarefa (rota protegida)
app.put("/tasks/:id", authenticate, (req, res) => {
  const { id } = req.params;
  const { text, done, user_id } = req.body;

  if (req.user.id != user_id) return res.status(403).json({ error: "Acesso negado" });

  db.query("UPDATE tasks SET text=?, done=? WHERE id=?", [text, done, id], (err) => {
    if (err) return res.status(500).json({ error: "Erro ao atualizar tarefa", details: err });
    res.json({ message: "Tarefa atualizada!" });
  });
});

// Deletar tarefa (rota protegida)
app.delete("/tasks/:id", authenticate, (req, res) => {
  const { id } = req.params;
  const { user_id } = req.body;

  if (req.user.id != user_id) return res.status(403).json({ error: "Acesso negado" });

  db.query("DELETE FROM tasks WHERE id=?", [id], (err) => {
    if (err) return res.status(500).json({ error: "Erro ao deletar tarefa", details: err });
    res.json({ message: "Tarefa deletada!" });
  });
});

// ----------------- SERVIDOR -----------------
app.listen(3000, () => console.log("Servidor rodando na porta 3000"));
