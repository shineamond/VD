import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths, StandardCopyOption}
import scala.util.Try

case class ProbeCase(
  sampleId: String,
  language: String,
  sourceFile: String,
  methodName: String,
  methodFullName: Option[String],
  lineStart: Option[Int],
  lineEnd: Option[Int],
  purpose: String
)

def baseName(value: String): String =
  Try(Paths.get(value).getFileName.toString).getOrElse(value)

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

def readCases(path: String, language: String): Seq[ProbeCase] =
  Files.readAllLines(Paths.get(path), StandardCharsets.UTF_8).toArray.toSeq
    .map(_.toString.trim)
    .filter(line => line.nonEmpty && !line.startsWith("#"))
    .map { line =>
      val parts = line.split("\\t", -1)
      parts.length match {
        case 5 =>
          ProbeCase(parts(0), parts(1), parts(2), parts(3), None, None, None, parts(4))
        case 8 =>
          ProbeCase(
            parts(0), parts(1), parts(2), parts(3),
            Option(parts(4)).filter(_.nonEmpty),
            Try(parts(5).toInt).toOption,
            Try(parts(6).toInt).toOption,
            parts(7)
          )
        case _ =>
          throw new IllegalArgumentException(
            s"Expected 5 or 8 TSV columns, got ${parts.length}: $line"
          )
      }
    }
    .filter(_.language == language)


@main def exec(
  cpgPath: String,
  casesTsv: String,
  outDir: String,
  workspaceDir: String,
  language: String
) = {
  switchWorkspace(workspaceDir)
  importCpg(cpgPath)

  val methodsByNameAndFile = cpg.method.l
    .groupBy(m => (m.name, baseName(m.filename)))
    .view
    .mapValues(_.sortBy(m => (m.filename, m.fullName, m.lineNumber.getOrElse(-1))))
    .toMap
  readCases(casesTsv, language).foreach { testCase =>
    val sourceBase = baseName(testCase.sourceFile)
    val candidates = methodsByNameAndFile.getOrElse((testCase.methodName, sourceBase), Seq.empty)
    val matches = candidates.filter { m =>
      testCase.methodFullName.forall(_ == m.fullName) &&
      testCase.lineStart.forall(value => m.lineNumber.contains(value)) &&
      testCase.lineEnd.forall(value => m.lineNumberEnd.contains(value))
    }

    if (matches.size != 1) {
      throw new IllegalStateException(
        s"Expected one method for ${testCase.sampleId}, " +
        s"name=${testCase.methodName}, fullName=${testCase.methodFullName}, " +
        s"source=$sourceBase, lineStart=${testCase.lineStart}, lineEnd=${testCase.lineEnd}, " +
        s"got ${matches.size} from ${candidates.size} name/file candidates"
      )
    }

    val method = matches.head
    val sampleDir = Paths.get(outDir, testCase.sampleId)
    val astDot = Iterator.single(method).dotAst.l.headOption
      .getOrElse(throw new IllegalStateException("Missing AST DOT"))
    val cfgDot = Iterator.single(method).dotCfg.l.headOption
      .getOrElse(throw new IllegalStateException("Missing CFG DOT"))
    val pdgDot = Iterator.single(method).dotPdg.l.headOption
      .getOrElse(throw new IllegalStateException("Missing PDG DOT"))
    def rawIntProperty(
      n: io.shiftleft.codepropertygraph.generated.nodes.AstNode,
      key: String
    ): Option[Int] =
      Try(n.property(key)).toOption.flatMap {
        case value: Integer => Some(value.intValue)
        case value: Int => Some(value)
        case _ => None
      }
    def rawLineEndOf(n: io.shiftleft.codepropertygraph.generated.nodes.AstNode): Option[Int] =
      rawIntProperty(n, "LINE_NUMBER_END")
    def referencedDeclarationId(
      n: io.shiftleft.codepropertygraph.generated.nodes.AstNode
    ): Option[String] = n match {
      case identifier: io.shiftleft.codepropertygraph.generated.nodes.Identifier =>
        Iterator.single(identifier).refsTo.id.headOption.map(_.toString)
      case _ => None
    }

    // Use the typed order accessor because generic property lookup may omit
    // ORDER, which would make same-line parameters sort lexically instead.
    val astNodeRows = method.ast.l
      .sortBy(n => (n.lineNumber.getOrElse(-1), rawLineEndOf(n).getOrElse(-1), n.label, n.code, n.id))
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
      s"\"sample_id\":${jsonString(testCase.sampleId)},",
      s"\"language\":${jsonString(testCase.language)},",
      s"\"source_file\":${jsonString(sourceBase)},",
      s"\"purpose\":${jsonString(testCase.purpose)},",
      s"\"method_name\":${jsonString(method.name)},",
      s"\"method_full_name\":${jsonString(method.fullName)},",
      s"\"method_filename\":${jsonString(baseName(method.filename))},",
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
}
