import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths, StandardCopyOption}
import scala.util.Try

def jsonEscape(value: String): String = value.flatMap {
  case '"' => "\\\""; case '\\' => "\\\\"; case '\n' => "\\n"
  case '\r' => "\\r"; case '\t' => "\\t"
  case c if c < ' ' => f"\\u${c.toInt}%04x"
  case c => c.toString
}

def js(value: String): String = s"\"${jsonEscape(value)}\""

def ji(value: Option[Int]): String = value.map(_.toString).getOrElse("null")

def baseName(value: String): String = Try(Paths.get(value).getFileName.toString).getOrElse(value)

def atomicWrite(path: java.nio.file.Path, text: String): Unit = {
  Files.createDirectories(path.getParent)
  val tmp = path.resolveSibling(path.getFileName.toString + ".tmp")
  Files.writeString(tmp, text, StandardCharsets.UTF_8)
  try Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
  catch { case _: Throwable => Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING) }
}

@main def exec(cpgPath: String, outPath: String, workspaceDir: String) = {
  switchWorkspace(workspaceDir)
  importCpg(cpgPath)
  val rows = cpg.method.l
    .sortBy(m => (baseName(m.filename), m.lineNumber.getOrElse(-1), m.lineNumberEnd.getOrElse(-1), m.fullName, m.id))
    .map { m =>
      Seq(
        "{",
        s"\"filename\":${js(baseName(m.filename))},",
        s"\"name\":${js(m.name)},",
        s"\"full_name\":${js(m.fullName)},",
        s"\"line_start\":${ji(m.lineNumber)},",
        s"\"line_end\":${ji(m.lineNumberEnd)},",
        s"\"node_count\":${m.ast.size},",
        s"\"is_external\":${m.isExternal}",
        "}"
      ).mkString
    }
    .mkString("\n") + "\n"
  atomicWrite(Paths.get(outPath), rows)
}
