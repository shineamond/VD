import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths, StandardCopyOption}
import scala.util.Try

// Minimal qualification extractor.
// It exports raw DOT from the public Joern traversals: dotAst, dotCfg, and dotCpg14.
// Python only canonicalizes these DOT files for testing. The production graph
// extractor must still be implemented in Joern/Scala against the project schema.

case class GoldenCase(sampleId: String, language: String, sourceFile: String, methodName: String)

def baseName(value: String): String =
  Try(Paths.get(value).getFileName.toString).getOrElse(value)

def jsonEscape(value: String): String =
  value.flatMap {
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

def readCases(path: String, language: String): Seq[GoldenCase] = {
  Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8).toArray.toSeq
    .map(_.toString.trim)
    .filter(line => line.nonEmpty && !line.startsWith("#"))
    .map { line =>
      val parts = line.split("\\t", -1)
      if (parts.length != 4) {
        throw new IllegalArgumentException(s"Expected 4 TSV columns, got ${parts.length}: $line")
      }
      GoldenCase(parts(0), parts(1), parts(2), parts(3))
    }
    .filter(_.language == language)
}

@main def exec(
  cpgPath: String,
  casesTsv: String,
  outDir: String,
  workspaceDir: String,
  language: String
) = {
  switchWorkspace(workspaceDir)
  importCpg(cpgPath)

  val cases = readCases(casesTsv, language)
  val allMethods = cpg.method.l

  cases.foreach { testCase =>
    val sourceBase = baseName(testCase.sourceFile)
    val matches = allMethods
      .filter { method =>
        method.name == testCase.methodName && baseName(method.filename) == sourceBase
      }
      .sortBy(method => (method.filename, method.fullName, method.lineNumber.getOrElse(-1)))

    if (matches.size != 1) {
      val candidates = allMethods
        .filter(_.name == testCase.methodName)
        .map(method => s"${method.name}\t${method.fullName}\t${method.filename}")
        .sorted
        .mkString("\\n")
      throw new IllegalStateException(
        s"Expected exactly one method for ${testCase.sampleId} " +
        s"name=${testCase.methodName} source=$sourceBase, got ${matches.size}. " +
        s"Same-name candidates:\\n$candidates"
      )
    }

    val method = matches.head
    val methodTraversal = Iterator.single(method)

    val astDot = methodTraversal.dotAst.l.headOption.getOrElse(throw new IllegalStateException("Missing AST DOT"))
    val cfgDot = Iterator.single(method).dotCfg.l.headOption.getOrElse(throw new IllegalStateException("Missing CFG DOT"))
    val cpg14Dot = Iterator.single(method).dotCpg14.l.headOption.getOrElse(throw new IllegalStateException("Missing CPG14 DOT"))

    val callNames = Iterator.single(method).call.name.l.distinct.sorted
    val callCodes = Iterator.single(method).call.code.l.distinct.sorted
    val controlTypes = Iterator.single(method).controlStructure.controlStructureType.l.distinct.sorted

    val sampleDir = Paths.get(outDir, testCase.sampleId)
    Files.createDirectories(sampleDir)

    val metadata = Seq(
      "{",
      s"\"schema_version\":1,",
      s"\"sample_id\":${jsonString(testCase.sampleId)},",
      s"\"language\":${jsonString(testCase.language)},",
      s"\"source_file\":${jsonString(sourceBase)},",
      s"\"method_name\":${jsonString(method.name)},",
      s"\"method_full_name\":${jsonString(method.fullName)},",
      s"\"method_filename\":${jsonString(baseName(method.filename))},",
      s"\"line_number\":${method.lineNumber.map(_.toString).getOrElse("null")},",
      s"\"call_names\":${jsonArray(callNames)},",
      s"\"call_codes\":${jsonArray(callCodes)},",
      s"\"control_structure_types\":${jsonArray(controlTypes)}",
      "}"
    ).mkString

    atomicWrite(sampleDir.resolve("metadata.json"), metadata + "\n")
    atomicWrite(sampleDir.resolve("ast.dot"), astDot.stripTrailing + "\n")
    atomicWrite(sampleDir.resolve("cfg.dot"), cfgDot.stripTrailing + "\n")
    atomicWrite(sampleDir.resolve("cpg14.dot"), cpg14Dot.stripTrailing + "\n")
  }
}
