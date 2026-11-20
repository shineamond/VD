import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths, StandardCopyOption}
import scala.util.Try

case class TargetCase(
  sampleId: String,
  sourceFile: String,
  targetStart: Int,
  targetEnd: Int
)

def normalizePath(value: String): String =
  value.replace('\\', '/').stripPrefix("./")

def jsonEscape(value: String): String = value.flatMap {
  case '"'  => "\\\""
  case '\\' => "\\\\"
  case '\b' => "\\b"
  case '\f' => "\\f"
  case '\n' => "\\n"
  case '\r' => "\\r"
  case '\t' => "\\t"
  case c if c < ' ' => f"\\u${c.toInt}%04x"
  case c => c.toString
}

def jsonString(value: String): String = s"\"${jsonEscape(value)}\""
def jsonArray(values: Seq[String]): String =
  values.map(jsonString).mkString("[", ",", "]")
def jsonInt(value: Option[Int]): String =
  value.map(_.toString).getOrElse("null")

def atomicWrite(path: Path, content: String): Unit = {
  Files.createDirectories(path.getParent)
  val tmp = path.resolveSibling(path.getFileName.toString + ".tmp")
  Files.writeString(tmp, content, StandardCharsets.UTF_8)
  try {
    Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
  } catch {
    case _: Throwable => Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING)
  }
}

def readCases(path: String): Seq[TargetCase] =
  Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8).toArray.toSeq
    .map(_.toString)
    .filter(_.nonEmpty)
    .map { line =>
      val parts = line.split("\\t", -1)
      if (parts.length != 4) {
        throw new IllegalArgumentException(
          s"Expected 4 TSV columns, got ${parts.length}: $line"
        )
      }
      val start = Try(parts(2).toInt).getOrElse(
        throw new IllegalArgumentException(s"Invalid target start: $line")
      )
      val end = Try(parts(3).toInt).getOrElse(
        throw new IllegalArgumentException(s"Invalid target end: $line")
      )
      if (start < 1 || end < start) {
        throw new IllegalArgumentException(s"Invalid target span: $line")
      }
      TargetCase(parts(0), normalizePath(parts(1)), start, end)
    }

def sourceMatches(methodFile: String, sourceFile: String): Boolean = {
  val methodPath = normalizePath(methodFile)
  methodPath == sourceFile || methodPath.endsWith("/" + sourceFile)
}

def rawIntProperty(
  n: io.shiftleft.codepropertygraph.generated.nodes.AstNode,
  key: String
): Option[Int] =
  Try(n.property(key)).toOption.flatMap {
    case value: Integer => Some(value.intValue)
    case value: Int => Some(value)
    case _ => None
  }

def rawLineEndOf(
  n: io.shiftleft.codepropertygraph.generated.nodes.AstNode
): Option[Int] =
  rawIntProperty(n, "LINE_NUMBER_END")

def referencedDeclarationId(
  n: io.shiftleft.codepropertygraph.generated.nodes.AstNode
): Option[String] = n match {
  case identifier: io.shiftleft.codepropertygraph.generated.nodes.Identifier =>
    Iterator.single(identifier).refsTo.id.headOption.map(_.toString)
  case _ => None
}

def exportResolved(
  method: io.shiftleft.codepropertygraph.generated.nodes.Method,
  target: TargetCase,
  outDir: String,
  language: String
): Unit = {
  val sampleDir = Paths.get(outDir, target.sampleId)
  val astDot = Iterator.single(method).dotAst.l.headOption
    .getOrElse(throw new IllegalStateException("Missing AST DOT"))
  val cfgDot = Iterator.single(method).dotCfg.l.headOption
    .getOrElse(throw new IllegalStateException("Missing CFG DOT"))
  val pdgDot = Iterator.single(method).dotPdg.l.headOption
    .getOrElse(throw new IllegalStateException("Missing PDG DOT"))

  val astNodeRows = method.ast.l
    .sortBy(n => (
      n.lineNumber.getOrElse(-1),
      rawLineEndOf(n).getOrElse(-1),
      n.label,
      n.code,
      n.id
    ))
    .map { n =>
      Seq(
        "{",
        s"\"raw_id\":${jsonString(n.id.toString)},",
        s"\"label\":${jsonString(n.label)},",
        s"\"code\":${jsonString(n.code)},",
        s"\"line_start\":${jsonInt(n.lineNumber)},",
        s"\"line_end\":${jsonInt(rawLineEndOf(n))},",
        s"\"column_start\":${jsonInt(rawIntProperty(n, "COLUMN_NUMBER"))},",
        s"\"column_end\":${jsonInt(rawIntProperty(n, "COLUMN_NUMBER_END"))},",
        s"\"order\":${jsonInt(Try(n.order).toOption)},",
        s"\"ref_id\":${referencedDeclarationId(n).map(jsonString).getOrElse("null")},",
        s"\"name\":${jsonString(Try(n.property("NAME").toString).getOrElse(""))},",
        s"\"type_full_name\":${jsonString(Try(n.property("TYPE_FULL_NAME").toString).getOrElse(""))}",
        "}"
      ).mkString
    }
    .mkString("\n") + "\n"

  val labels = method.ast.l.map(_.label).distinct.sorted
  val controls = Iterator.single(method)
    .controlStructure
    .controlStructureType
    .l
    .distinct
    .sorted

  val metadata = Seq(
    "{",
    s"\"schema_version\":1,",
    s"\"sample_id\":${jsonString(target.sampleId)},",
    s"\"language\":${jsonString(language)},",
    s"\"source_file\":${jsonString(target.sourceFile)},",
    s"\"purpose\":${jsonString("git_authoritative_targeted_joern")},",
    s"\"method_name\":${jsonString(method.name)},",
    s"\"method_full_name\":${jsonString(method.fullName)},",
    s"\"method_filename\":${jsonString(normalizePath(method.filename))},",
    s"\"line_start\":${method.lineNumber.map(_.toString).getOrElse("null")},",
    s"\"line_end\":${method.lineNumberEnd.map(_.toString).getOrElse("null")},",
    s"\"ast_labels\":${jsonArray(labels)},",
    s"\"control_structure_types\":${jsonArray(controls)}",
    "}"
  ).mkString

  atomicWrite(sampleDir.resolve("metadata.json"), metadata + "\n")
  atomicWrite(sampleDir.resolve("ast_nodes.jsonl"), astNodeRows)
  atomicWrite(sampleDir.resolve("ast.dot"), astDot.stripTrailing + "\n")
  atomicWrite(sampleDir.resolve("cfg.dot"), cfgDot.stripTrailing + "\n")
  atomicWrite(sampleDir.resolve("pdg.dot"), pdgDot.stripTrailing + "\n")
}

@main def exec(
  inputPath: String,
  casesTsv: String,
  outDir: String,
  resolutionPath: String,
  workspaceDir: String,
  language: String
) = {
  switchWorkspace(workspaceDir)
  importCode(inputPath)

  val methods = cpg.method.l
    .filter(m =>
      !m.isExternal &&
      m.name != "<global>" &&
      m.lineNumber.exists(_ >= 1) &&
      m.lineNumberEnd.exists(end => m.lineNumber.exists(start => end >= start))
    )

  val resolutionRows = readCases(casesTsv).map { target =>
    val candidates = methods.filter { method =>
      sourceMatches(method.filename, target.sourceFile) &&
      method.lineNumber.exists(_ <= target.targetStart) &&
      method.lineNumberEnd.exists(_ >= target.targetEnd)
    }
    if (candidates.isEmpty) {
      Seq(
        "{",
        s"\"sample_id\":${jsonString(target.sampleId)},",
        s"\"terminal_status\":${jsonString("target_method_missing")},",
        s"\"target_line_start\":${target.targetStart},",
        s"\"target_line_end\":${target.targetEnd},",
        "\"candidate_count\":0,",
        "\"method\":null",
        "}"
      ).mkString
    } else {
      val minWidth = candidates
        .map(m => m.lineNumberEnd.get - m.lineNumber.get)
        .min
      val tightest = candidates.filter(
        m => m.lineNumberEnd.get - m.lineNumber.get == minWidth
      )
      if (tightest.size != 1) {
        Seq(
          "{",
          s"\"sample_id\":${jsonString(target.sampleId)},",
          s"\"terminal_status\":${jsonString("target_method_ambiguous")},",
          s"\"target_line_start\":${target.targetStart},",
          s"\"target_line_end\":${target.targetEnd},",
          s"\"candidate_count\":${tightest.size},",
          "\"method\":null",
          "}"
        ).mkString
      } else {
        val method = tightest.head
        exportResolved(method, target, outDir, language)
        Seq(
          "{",
          s"\"sample_id\":${jsonString(target.sampleId)},",
          s"\"terminal_status\":${jsonString("target_method_resolved")},",
          s"\"target_line_start\":${target.targetStart},",
          s"\"target_line_end\":${target.targetEnd},",
          s"\"candidate_count\":${candidates.size},",
          "\"method\":{",
          s"\"name\":${jsonString(method.name)},",
          s"\"full_name\":${jsonString(method.fullName)},",
          s"\"filename\":${jsonString(normalizePath(method.filename))},",
          s"\"line_start\":${method.lineNumber.get},",
          s"\"line_end\":${method.lineNumberEnd.get},",
          s"\"node_count\":${method.ast.size}",
          "}",
          "}"
        ).mkString
      }
    }
  }

  atomicWrite(
    Paths.get(resolutionPath),
    resolutionRows.mkString("\n") + (if (resolutionRows.nonEmpty) "\n" else "")
  )
}
