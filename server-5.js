// REST API - Node.js (Express + JWT認証)
// 必要パッケージ: npm install express jsonwebtoken bcryptjs
// 起動方法: node server.js

const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "your-secret-key-change-in-production";
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || "your-refresh-secret-change-in-production";
const JWT_EXPIRES_IN = "1h";
const JWT_REFRESH_EXPIRES_IN = "7d";
const OPENAI_API_KEY = process.env.OPENAI_API_KEY || "";
const OPENAI_MODEL = process.env.OPENAI_MODEL || "gpt-4o-mini";
// 会話履歴ストア（ユーザーIDごとに最大20件保持）
const chatHistories = new Map();

const users = [
  {
    id: 1,
    name: "Alice",
    email: "alice@example.com",
    password: "$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi",
    role: "admin",
    createdAt: "2024-01-01",
  },
  {
    id: 2,
    name: "Bob",
    email: "bob@example.com",
    password: "$2a$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi",
    role: "user",
    createdAt: "2024-01-02",
  },
];

const items = [
  { id: 1, name: "アイテムA", description: "説明A", price: 1000, category: "electronics", stock: 10, createdAt: "2024-01-01" },
  { id: 2, name: "アイテムB", description: "説明B", price: 2000, category: "clothing", stock: 5, createdAt: "2024-01-02" },
  { id: 3, name: "アイテムC", description: "説明C", price: 3000, category: "electronics", stock: 0, createdAt: "2024-01-03" },
];

const categories = [
  { id: 1, name: "electronics", label: "電子機器", description: "スマホ・PC・家電など" },
  { id: 2, name: "clothing", label: "衣類", description: "服・靴・アクセサリーなど" },
  { id: 3, name: "food", label: "食品", description: "食べ物・飲み物など" },
];

const refreshTokenStore = new Set();

const rateLimitStore = new Map();

let nextItemId = 4;
let nextCategoryId = 4;

const sendSuccess = (res, data, statusCode = 200) => {
  res.status(statusCode).json({ success: true, data });
};

const sendError = (res, message, statusCode = 400) => {
  res.status(statusCode).json({ success: false, error: message });
};

const safeUser = (user) => {
  const { password: _, ...rest } = user;
  return rest;
};

app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    const ms = Date.now() - start;
    const color = res.statusCode >= 400 ? "\x1b[31m" : "\x1b[32m";
    console.log(`${color}[${new Date().toISOString()}] ${req.method} ${req.path} ${res.statusCode} ${ms}ms\x1b[0m`);
  });
  next();
});

const rateLimit = (maxRequests = 100, windowMs = 60 * 1000) => (req, res, next) => {
  const ip = req.ip || req.connection.remoteAddress;
  const now = Date.now();
  const windowStart = now - windowMs;

  if (!rateLimitStore.has(ip)) {
    rateLimitStore.set(ip, []);
  }

  const requests = rateLimitStore.get(ip).filter((t) => t > windowStart);
  requests.push(now);
  rateLimitStore.set(ip, requests);

  res.setHeader("X-RateLimit-Limit", maxRequests);
  res.setHeader("X-RateLimit-Remaining", Math.max(0, maxRequests - requests.length));

  if (requests.length > maxRequests) {
    return sendError(res, "リクエスト数が上限を超えました。しばらくしてから再試行してください", 429);
  }
  next();
};

const authRateLimit = rateLimit(10, 60 * 1000);
app.use(rateLimit(100, 60 * 1000));

const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return sendError(res, "認証トークンが必要です", 401);
  }

  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return sendError(res, "無効または期限切れのトークンです", 401);
  }
};

const requireAdmin = (req, res, next) => {
  if (req.user.role !== "admin") {
    return sendError(res, "管理者権限が必要です", 403);
  }
  next();
};

app.post("/api/auth/register", authRateLimit, async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return sendError(res, "name, email, password は必須です");
    }
    if (password.length < 8) {
      return sendError(res, "パスワードは8文字以上にしてください");
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return sendError(res, "有効なメールアドレスを入力してください");
    }

    const existingUser = users.find((u) => u.email === email);
    if (existingUser) {
      return sendError(res, "このメールアドレスは既に使用されています");
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = {
      id: users.length + 1,
      name,
      email,
      password: hashedPassword,
      role: "user",
      createdAt: new Date().toISOString().split("T")[0],
    };
    users.push(newUser);

    sendSuccess(res, { message: "ユーザー登録が完了しました", user: safeUser(newUser) }, 201);
  } catch (err) {
    sendError(res, "サーバーエラーが発生しました", 500);
  }
});
app.post("/api/auth/login", authRateLimit, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return sendError(res, "email と password は必須です");
    }

    const user = users.find((u) => u.email === email);
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return sendError(res, "メールアドレスまたはパスワードが正しくありません", 401);
    }

    const payload = { id: user.id, email: user.email, role: user.role };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
    const refreshToken = jwt.sign(payload, JWT_REFRESH_SECRET, { expiresIn: JWT_REFRESH_EXPIRES_IN });
    refreshTokenStore.add(refreshToken);

    sendSuccess(res, {
      message: "ログイン成功",
      token,
      refreshToken,
      expiresIn: JWT_EXPIRES_IN,
      user: safeUser(user),
    });
  } catch (err) {
    sendError(res, "サーバーエラーが発生しました", 500);
  }
});
app.post("/api/auth/refresh", (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) return sendError(res, "リフレッシュトークンが必要です", 401);
  if (!refreshTokenStore.has(refreshToken)) return sendError(res, "無効なリフレッシュトークンです", 401);

  try {
    const decoded = jwt.verify(refreshToken, JWT_REFRESH_SECRET);
    const payload = { id: decoded.id, email: decoded.email, role: decoded.role };
    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
    sendSuccess(res, { token, expiresIn: JWT_EXPIRES_IN });
  } catch (err) {
    refreshTokenStore.delete(refreshToken);
    sendError(res, "リフレッシュトークンが期限切れです。再ログインしてください", 401);
  }
});
app.post("/api/auth/logout", authenticate, (req, res) => {
  const { refreshToken } = req.body;
  if (refreshToken) refreshTokenStore.delete(refreshToken);
  sendSuccess(res, { message: "ログアウトしました" });
});
app.get("/api/auth/me", authenticate, (req, res) => {
  const user = users.find((u) => u.id === req.user.id);
  if (!user) return sendError(res, "ユーザーが見つかりません", 404);
  sendSuccess(res, safeUser(user));
});
app.patch("/api/auth/password", authenticate, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) {
      return sendError(res, "currentPassword と newPassword は必須です");
    }
    if (newPassword.length < 8) {
      return sendError(res, "新しいパスワードは8文字以上にしてください");
    }

    const user = users.find((u) => u.id === req.user.id);
    if (!(await bcrypt.compare(currentPassword, user.password))) {
      return sendError(res, "現在のパスワードが正しくありません", 401);
    }

    user.password = await bcrypt.hash(newPassword, 10);
    refreshTokenStore.clear();
    sendSuccess(res, { message: "パスワードを変更しました。再ログインしてください" });
  } catch (err) {
    sendError(res, "サーバーエラーが発生しました", 500);
  }
});
app.get("/api/items", authenticate, (req, res) => {
  const { page = 1, limit = 10, search, category, sortBy = "id", order = "asc", inStock } = req.query;

  let result = [...items];

  if (search) {
    result = result.filter(
      (item) => item.name.includes(search) || item.description.includes(search)
    );
  }
  if (category) {
    result = result.filter((item) => item.category === category);
  }
  if (inStock === "true") {
    result = result.filter((item) => item.stock > 0);
  }

  const validSortFields = ["id", "name", "price", "stock", "createdAt"];
  if (validSortFields.includes(sortBy)) {
    result.sort((a, b) => {
      if (a[sortBy] < b[sortBy]) return order === "asc" ? -1 : 1;
      if (a[sortBy] > b[sortBy]) return order === "asc" ? 1 : -1;
      return 0;
    });
  }

  const pageNum = parseInt(page);
  const limitNum = Math.min(parseInt(limit), 100); // 最大100件
  const startIndex = (pageNum - 1) * limitNum;
  const paginated = result.slice(startIndex, startIndex + limitNum);

  sendSuccess(res, {
    items: paginated,
    pagination: {
      total: result.length,
      page: pageNum,
      limit: limitNum,
      totalPages: Math.ceil(result.length / limitNum),
    },
  });
});
app.get("/api/items/:id", authenticate, (req, res) => {
  const item = items.find((i) => i.id === parseInt(req.params.id));
  if (!item) return sendError(res, "アイテムが見つかりません", 404);
  sendSuccess(res, item);
});
app.post("/api/items", authenticate, requireAdmin, (req, res) => {
  const { name, description, price, category, stock = 0 } = req.body;

  if (!name || !description || price === undefined) {
    return sendError(res, "name, description, price は必須です");
  }
  if (typeof price !== "number" || price < 0) {
    return sendError(res, "price は0以上の数値にしてください");
  }
  if (category && !categories.find((c) => c.name === category)) {
    return sendError(res, "存在しないカテゴリです");
  }

  const newItem = {
    id: nextItemId++,
    name,
    description,
    price,
    category: category || null,
    stock: parseInt(stock),
    createdAt: new Date().toISOString().split("T")[0],
  };
  items.push(newItem);
  sendSuccess(res, newItem, 201);
});
app.put("/api/items/:id", authenticate, requireAdmin, (req, res) => {
  const index = items.findIndex((i) => i.id === parseInt(req.params.id));
  if (index === -1) return sendError(res, "アイテムが見つかりません", 404);

  const { name, description, price, category, stock } = req.body;
  if (price !== undefined && (typeof price !== "number" || price < 0)) {
    return sendError(res, "price は0以上の数値にしてください");
  }
  if (category && !categories.find((c) => c.name === category)) {
    return sendError(res, "存在しないカテゴリです");
  }

  items[index] = {
    ...items[index],
    ...(name !== undefined && { name }),
    ...(description !== undefined && { description }),
    ...(price !== undefined && { price }),
    ...(category !== undefined && { category }),
    ...(stock !== undefined && { stock: parseInt(stock) }),
    updatedAt: new Date().toISOString().split("T")[0],
  };
  sendSuccess(res, items[index]);
});
app.delete("/api/items/:id", authenticate, requireAdmin, (req, res) => {
  const index = items.findIndex((i) => i.id === parseInt(req.params.id));
  if (index === -1) return sendError(res, "アイテムが見つかりません", 404);

  items.splice(index, 1);
  sendSuccess(res, { message: "削除しました" });
});
app.post("/api/chat", authenticate, async (req, res) => {
  if (!OPENAI_API_KEY) {
    return sendError(res, "OPENAI_API_KEY が設定されていません", 503);
  }

  const { message, systemPrompt, resetHistory = false } = req.body;
  if (!message || typeof message !== "string" || !message.trim()) {
    return sendError(res, "message は必須です");
  }

  const userId = req.user.id;

  if (resetHistory || !chatHistories.has(userId)) {
    chatHistories.set(userId, []);
  }

  const history = chatHistories.get(userId);
  history.push({ role: "user", content: message.trim() });

  // 履歴が20件を超えたら古いものから削除（システムプロンプト除く）
  if (history.length > 20) history.splice(0, history.length - 20);

  const messages = [
    { role: "system", content: systemPrompt || "あなたは親切で優秀なアシスタントです。日本語で回答してください。" },
    ...history,
  ];

  try {
    const response = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${OPENAI_API_KEY}`,
      },
      body: JSON.stringify({
        model: OPENAI_MODEL,
        messages,
        max_tokens: 1000,
        temperature: 0.7,
      }),
    });

    if (!response.ok) {
      const errData = await response.json();
      return sendError(res, `OpenAI APIエラー: ${errData.error?.message || response.statusText}`, 502);
    }

    const data = await response.json();
    const reply = data.choices[0].message.content;

    history.push({ role: "assistant", content: reply });

    sendSuccess(res, {
      reply,
      model: data.model,
      usage: data.usage,
      historyLength: history.length,
    });
  } catch (err) {
    sendError(res, "OpenAI APIへの接続に失敗しました", 502);
  }
});
app.delete("/api/chat/history", authenticate, (req, res) => {
  chatHistories.set(req.user.id, []);
  sendSuccess(res, { message: "会話履歴をリセットしました" });
});
app.get("/api/chat/history", authenticate, (req, res) => {
  const history = chatHistories.get(req.user.id) || [];
  sendSuccess(res, { history, count: history.length });
});
app.get("/api/categories", authenticate, (req, res) => {
  const withCount = categories.map((cat) => ({
    ...cat,
    itemCount: items.filter((i) => i.category === cat.name).length,
  }));
  sendSuccess(res, withCount);
});
app.post("/api/categories", authenticate, requireAdmin, (req, res) => {
  const { name, label, description } = req.body;
  if (!name || !label) return sendError(res, "name と label は必須です");
  if (categories.find((c) => c.name === name)) {
    return sendError(res, "このカテゴリ名は既に使用されています");
  }

  const newCategory = { id: nextCategoryId++, name, label, description: description || "" };
  categories.push(newCategory);
  sendSuccess(res, newCategory, 201);
});
app.delete("/api/categories/:name", authenticate, requireAdmin, (req, res) => {
  const index = categories.findIndex((c) => c.name === req.params.name);
  if (index === -1) return sendError(res, "カテゴリが見つかりません", 404);
  if (items.some((i) => i.category === req.params.name)) {
    return sendError(res, "このカテゴリにはアイテムが存在するため削除できません");
  }

  categories.splice(index, 1);
  sendSuccess(res, { message: "カテゴリを削除しました" });
});
app.get("/api/users", authenticate, requireAdmin, (req, res) => {
  sendSuccess(res, users.map(safeUser));
});
app.patch("/api/users/:id/role", authenticate, requireAdmin, (req, res) => {
  const user = users.find((u) => u.id === parseInt(req.params.id));
  if (!user) return sendError(res, "ユーザーが見つかりません", 404);
  if (user.id === req.user.id) return sendError(res, "自分のロールは変更できません");

  const { role } = req.body;
  if (!["admin", "user"].includes(role)) {
    return sendError(res, "role は 'admin' または 'user' である必要があります");
  }

  user.role = role;
  sendSuccess(res, { message: "ロールを変更しました", user: safeUser(user) });
});
app.delete("/api/users/:id", authenticate, requireAdmin, (req, res) => {
  const index = users.findIndex((u) => u.id === parseInt(req.params.id));
  if (index === -1) return sendError(res, "ユーザーが見つかりません", 404);
  if (users[index].id === req.user.id) {
    return sendError(res, "自分自身は削除できません");
  }

  users.splice(index, 1);
  sendSuccess(res, { message: "ユーザーを削除しました" });
});
app.get("/health", (req, res) => {
  sendSuccess(res, {
    status: "ok",
    timestamp: new Date().toISOString(),
    uptime: `${Math.floor(process.uptime())}s`,
    stats: { users: users.length, items: items.length, categories: categories.length },
  });
});
app.use((req, res) => {
  sendError(res, `エンドポイント ${req.method} ${req.path} は存在しません`, 404);
});
app.listen(PORT, () => {
  console.log(`✅ サーバー起動中: http://localhost:${PORT}`);
  console.log(`\n📋 エンドポイント一覧:`);
  const routes = [
    "AUTH:  POST /register  POST /login  POST /refresh  POST /logout",
    "AUTH:  GET  /me        PATCH /password",
    "CHAT:  POST /api/chat  GET /history  DELETE /history  [要認証]",
    "ITEMS: GET/POST /api/items  GET/PUT/DELETE /api/items/:id",
    "CAT:   GET/POST /api/categories  DELETE /api/categories/:name",
    "USERS: GET /api/users  PATCH /users/:id/role  DELETE /users/:id  [管理者]",
    "MISC:  GET /health",
  ];
  routes.forEach((r) => console.log(`  ${r}`));
});

module.exports = app;
