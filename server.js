require("dotenv").config()
const express = require("express")
const bcrypt = require("bcrypt")
const jwt = require("jsonwebtoken")
const marked=require("marked")
const sanitizeHTML=require('sanitize-html')
const cookieParser = require("cookie-parser")
const db = require("better-sqlite3")("ourApp.db")

db.pragma("journal_mode=WAL") // allow concurrent reads/writes

// ==========================
// DATABASE SETUP
// ==========================
const createTables = db.transaction(() => {
    db.prepare(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL
        )
    `).run()

    db.prepare(`
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    createdDate TEXT DEFAULT (datetime('now','localtime')),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    authorid INTEGER NOT NULL,
    FOREIGN KEY (authorid) REFERENCES users(id)
)
`).run()

})
createTables()

// ==========================
// EXPRESS SETUP
// ==========================
const app = express()

app.set("view engine", "ejs")
app.use(express.urlencoded({ extended: false }))
app.use(express.json())
app.use(express.static("public"))
app.use(cookieParser())

// ==========================
// MIDDLEWARE TO DECODE JWT
// ==========================
app.use(function (req, res, next) {
    //make our markdown function availabke
    res.locals.filterUserHTML=function(content){
        return sanitizeHTML(marked.parse(content) , {
            allowedTags:["p","br","ol","ul","li","strong","bold","i","em","h1"],
            allowedAttributes:{}
        })
    }
    res.locals.errors = []

    try {
        const decoded = jwt.verify(req.cookies.ourSimpleApp || "", process.env.JWTSECRET)
        req.user = decoded
    } catch (err) {
        req.user = false
    }

    res.locals.user = req.user
    next()
})

// ==========================
// ROUTES
// ==========================

// HOME PAGE
app.get("/", (req, res) => {
    if (req.user){
        const postsStatement=db.prepare("SELECT * FROM posts WHERE authorid=? ORDER BY createdDate DESC")
        const posts=postsStatement.all(req.user.userid)
         return res.render("dashboard",{posts})
    }
    res.render("homepage")
})

// LOGIN PAGE
app.get("/login", (req, res) => {
    res.render("login")
})

// LOGOUT
app.get("/logout", (req, res) => {
    res.clearCookie("ourSimpleApp")
    res.redirect("/")
})

// ==========================
// LOGIN POST
// ==========================
app.post("/login", (req, res) => {
    const username = (req.body.username || "").trim()
    const password = req.body.password || ""
    let errors = []

    if (!username || !password) errors.push("Invalid username/password")
    if (errors.length) return res.render("login", { errors })

    const user = db.prepare("SELECT * FROM users WHERE username=?").get(username)

    if (!user) {
        errors.push("Invalid username/password")
        return res.render("login", { errors })
    }

    const isMatch = bcrypt.compareSync(password, user.password)
    if (!isMatch) {
        errors.push("Invalid username/password")
        return res.render("login", { errors })
    }

    // Create JWT cookie
    const token = jwt.sign({
        userid: user.id,
        username: user.username,
        exp: Math.floor(Date.now() / 1000) + 60*60*24 // 24h
    }, process.env.JWTSECRET)

    res.cookie("ourSimpleApp", token, {
        httpOnly: true,
        secure: false, // false for localhost
        sameSite: "strict",
        maxAge: 1000 * 60 * 60 * 24
    })

    res.redirect("/")
})


function mustBeLoggedIn(req,res,next){
    if(req.user){
        return next()
    }
    return res.redirect("/")
}

app.get("/create-post",mustBeLoggedIn,(req,res)=>{
    res.render("create-post")
})
function sharedPostValidation(req){
    const errors=[]
    if(typeof req.body.title != "string") req.body.title=""
    if(typeof req.body.body != "string") req.body.body=""   
    
    //trim-sanitize or strip out html
    req.body.title=sanitizeHTML(req.body.title.trim(),{allowedTags:[],allowedAttributes:{}})
    req.body.body=sanitizeHTML(req.body.body.trim(),{allowedTags:[],allowedAttributes:{}})
    if(!req.body.title) errors.push("you must provide a title")
    if(!req.body.body) errors.push("you must provide a body")
    
    return errors
}


app.get("/edit-post/:id",mustBeLoggedIn,(req,res)=>{
    //try to look up the post in question
    const statement=db.prepare("SELECT * FROM posts WHERE  id=?")
    const post=statement.get(req.params.id)



    if(!post){
        res.redirect("/")
    }
    //if you are not the author redirect to homepage
    if(post.authorid != req.user.userid){
        return res.redirect("/")
    }
    //otherwise ,render the edit post template
    res.render("edit-post",{post})
})


app.post("edit-post",mustBeLoggedIn,(req,res)=>{
    //try to look up the post in question
    const statement=db.prepare("SELECT * FROM posts WHERE  id=?")
    const post=statement.get(req.params.id)



    if(!post){
        res.redirect("/")
    }
    //if you are not the author redirect to homepage
    if(post.authorid != req.user.userid){
        return res.redirect("/")
    }

    const errors=sharedPostValidation(req)

    if(errors.length){
        return res.render("edit-post",{errors})
    }
        const updateStatement=db.prepare("UPDATE posts SET title=? ,body=?  WHERE id=?")
        updateStatement.run(req.body.title,req.body.body,req.params.id)

        res.redirect(`/post/${req.params.id}`)
    
})

app.get("/delete-post/:id",mustBeLoggedIn,(req,res)=>{
     //try to look up the post in question
    const statement=db.prepare("SELECT * FROM posts WHERE  id=?")
    const post=statement.get(req.params.id)



    if(!post){
        res.redirect("/")
    }
    //if you are not the author redirect to homepage
    if(post.authorid != req.user.userid){
        return res.redirect("/")
    }

    const deleteStatement=db.prepare("DELETE FROM posts WHERE id=?")
    deleteStatement.run(req.params.id)

    res.redirect("/")

})



app.get("/post/:id",(req,res)=>{
    const statement=db.prepare("SELECT posts.*,users.username  FROM posts INNER JOIN users ON posts.authorid=users.id WHERE posts.id = ?")
    const post=statement.get(req.params.id)

    if(!post){
        return res.redirect("/")

    }

    const isAuthor=post.authorid === req.user.userid
    res.render("single-post",{post,isAuthor})
})





app.post("/create-post",mustBeLoggedIn,(req,res)=>{
    const errors=sharedPostValidation(req)

    if(errors.length){
        return res.render("create-post",{errors})

    }
    //save into databse
    const ourStatement=db.prepare("INSERT INTO posts  (title,body,authorid,createdDate) VALUES (?,?,?,?)")
    const result=ourStatement.run(req.body.title,req.body.body,req.user.userid,new Date().toISOString())

    const getPostStatement=db.prepare("SELECT * FROM posts WHERE ROWID=?")
    const realPost=getPostStatement.get(result.lastInsertRowid)

    res.redirect(`/post/${realPost.id}`)
})

/*app.post("/create-post", mustBeLoggedIn, (req, res) => {
    const errors = sharedPostValidation(req)

    if (errors.length) {
        return res.render("create-post", { errors })
    }

    // Insert post (let SQLite set createdDate automatically)
    const insertPost = db.prepare("INSERT INTO posts (title, body, authorid) VALUES (?, ?, ?)")
    const result = insertPost.run(req.body.title, req.body.body, req.user.userid)

    // Get the inserted post by id
    const getPost = db.prepare("SELECT * FROM posts WHERE id=?")
    const post = getPost.get(result.lastInsertRowid)

    res.redirect(`/post/${post.id}`)
})
*/


// ==========================
// REGISTER POST
// ==========================
app.post("/register", (req, res) => {
    const username = (req.body.username || "").trim()
    const password = req.body.password || ""
    const errors = []

    // VALIDATION
    if (!username) errors.push("You must provide a username")
    if (username.length < 3) errors.push("Username must be at least 3 characters")
    if (username.length > 10) errors.push("Username cannot exceed 10 characters")
    if (!/^[a-zA-Z0-9]+$/.test(username)) errors.push("Username can only contain letters and numbers")

    if (!password) errors.push("You must provide a password")
    if (password.length < 12) errors.push("Password must be at least 12 characters")
    if (password.length > 70) errors.push("Password cannot exceed 70 characters")

    if (errors.length) return res.render("homepage", { errors })

    // CHECK IF USER ALREADY EXISTS
    const existingUser = db.prepare("SELECT * FROM users WHERE username=?").get(username)
    if (existingUser) return res.render("homepage", { errors: ["Username already exists!"] })

    // HASH PASSWORD
    const hashedPassword = bcrypt.hashSync(password, 10)

    // INSERT INTO DB
    const insert = db.prepare("INSERT INTO users (username, password) VALUES (?,?)")
    const result = insert.run(username, hashedPassword)
    const user = db.prepare("SELECT * FROM users WHERE ROWID=?").get(result.lastInsertRowid)

    // CREATE JWT COOKIE
    const token = jwt.sign({
        userid: user.id,
        username: user.username,
        exp: Math.floor(Date.now() / 1000) + 60*60*24 // 24h
    }, process.env.JWTSECRET)

    res.cookie("ourSimpleApp", token, {
        httpOnly: true,
        secure: false, // false for localhost
        sameSite: "strict",
        maxAge: 1000 * 60 * 60 * 24
    })

    res.redirect("/")
})

// ==========================
// START SERVER
// ==========================
//app.listen(3000, () => console.log("Server running on http://localhost:3000"))

const PORT = process.env.PORT || 3000
app.listen(PORT, () => console.log("Server running"))