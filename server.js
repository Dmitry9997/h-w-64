// server.js
const express = require("express");
const path = require("path");
const app = express();
const favicon = require("serve-favicon");
const cookieParser = require("cookie-parser");
const session = require("express-session");
const passport = require("passport");
const LocalStrategy = require("passport-local").Strategy;
const bcrypt = require("bcrypt");
const mongoose = require("mongoose");
require("dotenv").config();

const PORT = process.env.PORT || 3000;

// ---------- MongoDB ----------
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ MongoDB connected"))
  .catch((err) => console.error("❌ MongoDB error:", err));

// ---------- User Schema ----------
const UserSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
});

UserSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

UserSchema.methods.comparePassword = function (candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model("User", UserSchema);

// ---------- Article Schema ----------
const ArticleSchema = new mongoose.Schema({
  title: { type: String, required: true },
  content: { type: String, required: true },
});

const Article = mongoose.model("Article", ArticleSchema);

// ---------- Middleware ----------
function ensureAuthenticated(req, res, next) {
  if (req.isAuthenticated()) return next();
  res.redirect("/login");
}

app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));
app.use(favicon(path.join(__dirname, "public", "favicon.ico")));
app.use(cookieParser());

// ---------- Session ----------
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true },
  })
);

// ---------- Passport ----------
app.use(passport.initialize());
app.use(passport.session());

passport.use(
  new LocalStrategy(
    { usernameField: "email" },
    async (email, password, done) => {
      try {
        const user = await User.findOne({ email });
        if (!user) return done(null, false, { message: "Неверный email" });

        const isMatch = await user.comparePassword(password);
        if (!isMatch) return done(null, false, { message: "Неверный пароль" });

        return done(null, user);
      } catch (err) {
        return done(err);
      }
    }
  )
);

passport.serializeUser((user, done) => done(null, user._id));
passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findById(id);
    done(null, user);
  } catch (err) {
    done(err);
  }
});

// ---------- View Engine ----------
app.set("views", path.join(__dirname, "views"));
app.set("view engine", "pug");
app.engine("ejs", require("ejs").__express);

// ---------- ROUTES ----------

// Главная
app.get("/", (req, res) => {
  const theme = req.cookies.theme || "light";
  if (req.isAuthenticated()) {
    return res.render("index", { username: req.user.name, theme });
  }
  res.render("home", { theme });
});

// ---------- Регистрация ----------
app.get("/register", (req, res) => {
  const theme = req.cookies.theme || "light";
  res.render("register", { theme });
});

app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6) {
    return res.send("❌ Все поля обязательны и пароль >= 6 символов");
  }

  const existingUser = await User.findOne({ email });
  if (existingUser)
    return res.send("❌ Пользователь с таким email уже существует");

  const user = new User({ name, email, password });
  await user.save();

  res.redirect("/login");
});

// ---------- Логин ----------
app.get("/login", (req, res) => {
  const theme = req.cookies.theme || "light";
  res.render("login", { theme });
});

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/",
    failureRedirect: "/login",
    failureFlash: false,
  })
);

// ---------- Профиль ----------
app.get("/profile", ensureAuthenticated, (req, res) => {
  const theme = req.cookies.theme || "light";
  res.render("profile", { username: req.user.name, theme });
});

// ---------- Logout ----------
app.get("/logout", (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    res.redirect("/login");
  });
});

// ---------- Users ----------
app.get("/users", async (req, res) => {
  const theme = req.cookies.theme || "light";
  const users = await User.find();
  res.render("users/index", { users, theme });
});

app.get("/users/:userId", async (req, res) => {
  const theme = req.cookies.theme || "light";
  const user = await User.findById(req.params.userId);
  if (!user) return res.status(404).send("User not found");
  res.render("users/users", { user, theme });
});

// ---------- Articles ----------
app.get("/articles", async (req, res) => {
  const theme = req.cookies.theme || "light";
  const articles = await Article.find();
  res.render("articles/index.ejs", { articles, theme });
});

app.get("/articles/:articleId", async (req, res) => {
  const theme = req.cookies.theme || "light";
  const article = await Article.findById(req.params.articleId);
  if (!article) return res.status(404).send("Article not found");
  res.render("articles/article.ejs", { article, theme });
});

// ---------- Тема ----------
app.get("/set-theme/:theme", (req, res) => {
  const theme = req.params.theme;
  res.cookie("theme", theme, { maxAge: 30 * 24 * 60 * 60 * 1000 });
  res.redirect(req.get("Referer") || "/");
});

// ---------- Запуск ----------
app.listen(PORT, () => {
  console.log(`✅ Server running at http://localhost:${PORT}`);
});
