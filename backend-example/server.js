import express from "express";
import pg from "pg";
const { Pool } = pg;
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const app = express();
const PORT = 4000;

// Connect to PostgreSQL
let pool;

async function connectToPG() {
  try {
    pool = new Pool({
      user: process.env.PG_USER,
      host: process.env.PG_HOST,
      database: process.env.PG_DATABASE,
      password: process.env.PG_PWD,
      port: process.env.PG_PORT,
    });
  } catch (error) {
    console.error("Error connecting to PostgreSQL:", error);
  }
}

connectToPG();

// Open Port
app.listen(PORT, () => {
  console.log(`Server is running on http://localhost:${PORT}`);
});

// Register a new user// Register a new user
app.post("/users", express.json(), async (req, res) => {
  try {
    const { username, password } = req.body;

    // Basic body request check
    if (!username || !password) {
      return res
        .status(400)
        .json({ error: "Username and password both needed to register." });
    }

    // Creating hashed password (search up bcrypt online for more info)
    // and storing user info in database
    const hashedPassword = await bcrypt.hash(password, 10);
    const result = await pool.query(
      "INSERT INTO users (username, password) VALUES ($1, $2) RETURNING id",
      [username, hashedPassword]
    );

    // Returning JSON Web Token (search JWT for more explanation)
    const token = jwt.sign({ userId: result.rows[0].id }, "secret-key", { expiresIn: "1h" });
    res.status(201).json({ response: "User registered successfully.", token });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});


// Log in an existing user
app.post("/users/token", express.json(), async (req, res) => {
  try {
    const { username, password } = req.body;

    // Basic body request check
    if (!username || !password) {
      return res
        .status(400)
        .json({ error: "Username and password both needed to login." });
    }

    // Find username in database
    const result = await pool.query("SELECT * FROM users WHERE username = $1", [username]);
    const user = result.rows[0];

    // Validate user against hashed password in database
    if (user && (await bcrypt.compare(password, user.password))) {
      const token = jwt.sign({ userId: user.id }, "secret-key", { expiresIn: "1h" });

      // Send JSON Web Token to valid user
      res.json({ response: "User logged in succesfully.", token: token }); //Implicitly status 200
    } else {
      res.status(401).json({ error: "Authentication failed." });
    }
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});


// Post a note belonging to the user
app.post("/notes", express.json(), async (req, res) => {
  try {
    // Basic body request check
    const { title, content } = req.body;
    if (!title || !content) {
      return res
        .status(400)
        .json({ error: "Title and content are both required." });
    }

    // Verify the JWT from the request headers
    const token = req.headers.authorization.split(" ")[1];
    jwt.verify(token, "secret-key", async (err, decoded) => {
      if (err) {
        return res.status(401).send("Unauthorized.");
      }

      const result = await pool.query(
        "INSERT INTO notes (title, content, user_id) VALUES ($1, $2, $3) RETURNING id",
        [title, content, decoded.userId]
      );

      res.json({
        response: "Note added succesfully.",
        insertedId: result.rows[0].id,
      });
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Retrieve a note belonging to the user
app.get("/notes/:noteId", express.json(), async (req, res) => {
  try {
    // Basic param checking
    const noteId = req.params.noteId;
    if (!Number.isInteger(Number(noteId))) {
      return res.status(400).json({ error: "Invalid note ID." });
    }

    // Verify the JWT from the request headers
    const token = req.headers.authorization.split(" ")[1];
    jwt.verify(token, "secret-key", async (err, decoded) => {
      if (err) {
        return res.status(401).send("Unauthorized.");
      }

      const result = await pool.query(
        "SELECT * FROM notes WHERE id = $1 AND user_id = $2",
        [noteId, decoded.userId]
      );

      if (result.rows.length === 0) {
        return res
          .status(404)
          .json({ error: "Unable to find note with given ID." });
      }
      res.json({ response: result.rows[0] });
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// a GET endpoint at /notes  retrive all existing notes for a specific user
app.get("/notes", express.json(), async (req, res) =>{
    try {
    // Verify the JWT from the request headers
    const token = req.headers.authorization.split(" ")[1];
    jwt.verify(token, "secret-key", async (err, decoded) => {
      if (err) {
        return res.status(401).send("Unauthorized.");
      }

      const result = await pool.query(
        "SELECT * FROM notes WHERE user_id = $1",
        [decoded.userId]
      );

      res.json({ response: result.rows[0] });
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete("/notes/:noteId", express.json(), async (req, res) =>{
    try {
    // Basic param checking
    const noteId = req.params.noteId;
    if (!Number.isInteger(Number(noteId))) {
      return res.status(400).json({ error: "Invalid note ID." });
    }

    // Verify the JWT from the request headers
    const token = req.headers.authorization.split(" ")[1];
    jwt.verify(token, "secret-key", async (err, decoded) => {
      if (err) {
        return res.status(401).send("Unauthorized.");
      }
      // check if note even exists
      const result = await pool.query(
        "SELECT * FROM notes WHERE id=$1 AND user_id = $2",
        [noteId, decoded.userId]
      );
      if (result.rows.length === 0) {
        return res
          .status(404)
          .json({ error: "Unable to find note with given ID." });
      }

      const result2 = await pool.query(
        "DELETE FROM notes WHERE id=$1 AND user_id = $2",
        [noteId, decoded.userId]
      );

      res.json({ response: "Document with ID " + noteId + " properly deleted" });
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// a PATCH endpoint at /notes/:noteId to edit an existing note given the id.
app.patch("/notes/:noteId", express.json(), async (req, res) =>{
    try {
    // Basic param checking
    const noteId = req.params.noteId;
    if (!Number.isInteger(Number(noteId))) {
      return res.status(400).json({ error: "Invalid note ID." });
    }

    const { title, content } = req.body;
    if (!title && !content) {
      return res
        .status(400)
        .json({ error: "Please provide title or content value to update." });
    }
    
    // Verify the JWT from the request headers
    const token = req.headers.authorization.split(" ")[1];
    jwt.verify(token, "secret-key", async (err, decoded) => {
      if (err) {
        return res.status(401).send("Unauthorized.");
      }
      // check if note even exists
      const result = await pool.query(
        "SELECT * FROM notes WHERE id=$1 AND user_id = $2",
        [noteId, decoded.userId]
      );
      if (result.rows.length === 0) {
        return res
          .status(404)
          .json({ error: "Unable to find note with given ID." });
      }

      if (!title){
        //only update content
        const result2 = await pool.query(
        "UPDATE notes SET content =$1 WHERE id=$2 AND user_id = $3",
        [content, noteId, decoded.userId])
      }
      else if(!content){
        // only update content
        const result3 = await pool.query(
        "UPDATE notes SET title=$1 WHERE id=$2 AND user_id = $3",
        [title, noteId, decoded.userId]);
      }
      else{ // otherwise update both title and content
      const result4 = await pool.query(
        "UPDATE notes SET title=$1, content=$2 WHERE id=$3 AND user_id = $4",
        [title, content, noteId, decoded.userId]
      );
    }

      res.json({ response: "Document with ID " + noteId + " properly updated" });
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// a DELETE endpoint at /notes/:noteId to delete an existing note given the id.