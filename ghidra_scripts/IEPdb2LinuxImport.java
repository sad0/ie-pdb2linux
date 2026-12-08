// Import Linux (Itanium ABI) type layouts produced by ie-pdb2linux.
// Creates structures, unions, enums and vtable structures from types.json,
// placed in categories that mirror the C++ namespaces, so Ghidra finds a
// class structure for "this" on its own. Optionally sets the type of an
// explicit "this" parameter and of each class's vtable pointer.
//
// Usage: open your Linux game binary in Ghidra, run this script, pick the
// types.json written by "python3 -m ie_pdb2linux".
//@category Data Types
//@author ie-pdb2linux
//@menupath
//@toolbar

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class IEPdb2LinuxImport extends GhidraScript {

    private DataTypeManager dtm;
    private final Map<String, DataType> byName = new HashMap<>();
    private final Map<String, Integer> sizes = new HashMap<>();
    private int warnings = 0;

    @Override
    protected void run() throws Exception {
        // Headless: analyzeHeadless ... -postScript IEPdb2LinuxImport.java types.json [this|nothis] [Type ...]
        String[] args = getScriptArgs();
        File f;
        boolean applyThis;
        if (args.length > 0) {
            f = new File(args[0]);
            applyThis = args.length < 2 || !"nothis".equals(args[1]);
        }
        else {
            f = askFile("types.json from ie-pdb2linux", "Import");
            applyThis = askYesNo("ie-pdb2linux", "Also set the type of explicit 'this' parameters?");
        }
        String text = new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
        Map<String, Object> doc = obj(new Json(text).parse());
        dtm = currentProgram.getDataTypeManager();
        int tx = dtm.startTransaction("ie-pdb2linux import");
        boolean ok = false;
        try {
            importAll(doc);
            if (applyThis) {
                applyThisTypes();
            }
            ok = true;
        } finally {
            dtm.endTransaction(tx, ok);
        }
        println("ie-pdb2linux: " + byName.size() + " types imported, " + warnings + " warnings");
        for (int i = 2; i < args.length; i++) {
            describe(args[i]);
        }
    }

    /** Print a structure's size and components (used by headless checks). */
    private void describe(String name) {
        DataType dt = byName.get(name);
        if (!(dt instanceof Composite)) {
            println("CHECK " + name + ": not found");
            return;
        }
        Composite c = (Composite) dt;
        println("CHECK " + name + " " + dt.getCategoryPath() + " size=0x" +
            Integer.toHexString(dt.getLength()) + " components=" + c.getNumDefinedComponents());
        for (DataTypeComponent comp : c.getDefinedComponents()) {
            println("CHECK   +0x" + Integer.toHexString(comp.getOffset()) + " " +
                comp.getFieldName() + " : " + comp.getDataType().getDisplayName() +
                " (" + comp.getLength() + ")");
        }
        // a few member functions, to see which type their 'this' has
        int shown = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && shown < 4) {
            Function fn = it.next();
            Namespace ns = fn.getParentNamespace();
            if (ns != null && name.equals(ns.getName(true)) && fn.getParameterCount() > 0) {
                println("CHECK   fn " + fn.getPrototypeString(false, false) + "  [" +
                    fn.getCallingConventionName() + "]");
                shown++;
            }
        }
    }

    // ------------------------------------------------------------- import
    private void importAll(Map<String, Object> doc) throws Exception {
        List<Object> types = arr(doc.get("types"));
        List<Object> enums = arr(doc.get("enums"));
        List<Object> vtables = arr(doc.get("vtables"));

        for (Object o : enums) {
            Map<String, Object> e = obj(o);
            String name = str(e.get("name"));
            int size = num(e.get("size"));
            if (size != 1 && size != 2 && size != 4 && size != 8) {
                size = 4;
            }
            String[] cat = splitName(name);
            EnumDataType ed = new EnumDataType(new CategoryPath(cat[0]), cat[1], size, dtm);
            for (Object v : arr(e.get("values"))) {
                List<Object> pair = arr(v);
                try {
                    ed.add(str(pair.get(0)), ((Number) pair.get(1)).longValue());
                }
                catch (Exception ex) {
                    // duplicate names or out-of-range values: keep going
                }
            }
            byName.put("enum:" + name, dtm.addDataType(ed, DataTypeConflictHandler.REPLACE_HANDLER));
        }

        // pass 1: empty composites of the right size
        List<Map<String, Object>> all = new ArrayList<>();
        for (Object o : types) {
            all.add(obj(o));
        }
        for (Object o : vtables) {
            Map<String, Object> v = obj(o);
            Map<String, Object> t = new HashMap<>();
            t.put("name", v.get("name"));
            t.put("kind", "struct");
            t.put("size", (double) (8 * arr(v.get("slots")).size()));
            t.put("vtable", v);
            all.add(t);
        }
        for (Map<String, Object> t : all) {
            String name = str(t.get("name"));
            int size = num(t.get("size"));
            String[] cat = splitName(name);
            CategoryPath cp = new CategoryPath(cat[0]);
            Composite c;
            if ("union".equals(t.get("kind"))) {
                c = new UnionDataType(cp, cat[1], dtm);
            }
            else {
                c = new StructureDataType(cp, cat[1], size, dtm);
            }
            if (t.get("cpp_name") != null) {
                c.setDescription(str(t.get("cpp_name")) + (t.get("notes") != null ?
                    " | " + String.join(" | ", strList(t.get("notes"))) : ""));
            }
            DataType added = dtm.addDataType(c, DataTypeConflictHandler.REPLACE_HANDLER);
            byName.put(name, added);
            sizes.put(name, size);
        }

        // pass 2: fields
        for (Map<String, Object> t : all) {
            monitor.checkCancelled();
            String name = str(t.get("name"));
            Composite c = (Composite) byName.get(name);
            if (t.get("vtable") != null) {
                fillVtable((Structure) c, obj(t.get("vtable")));
                continue;
            }
            if (c instanceof Structure) {
                Structure s = (Structure) c;
                s.deleteAll();
                // an empty structure reports length 1 in Ghidra
                int cur = s.isZeroLength() ? 0 : s.getLength();
                if (cur < num(t.get("size"))) {
                    s.growStructure(num(t.get("size")) - cur);
                }
            }
            for (Object fo : arr(t.get("fields"))) {
                Map<String, Object> fld = obj(fo);
                try {
                    addField(c, fld);
                }
                catch (Exception ex) {
                    warnings++;
                    printerr(name + "." + str(fld.get("name")) + ": " + ex.getMessage());
                }
            }
            if (c instanceof Structure && c.getLength() != num(t.get("size"))) {
                warnings++;
                printerr(name + ": size " + c.getLength() + " != " + num(t.get("size")));
            }
            if (c instanceof Union && c.getLength() < num(t.get("size"))) {
                int pad = num(t.get("size"));
                c.add(new ArrayDataType(Undefined1DataType.dataType, pad, 1, dtm), pad, "_size", null);
            }
        }
    }

    private void addField(Composite c, Map<String, Object> fld) throws Exception {
        String fname = str(fld.get("name"));
        int off = num(fld.get("off"));
        int size = num(fld.get("size"));
        Map<String, Object> tref = obj(fld.get("type"));
        if (fld.containsKey("bits")) {
            int bitOff = num(fld.get("bit_off"));
            int bits = num(fld.get("bits"));
            DataType base = intType(size, false);
            if (c instanceof Structure) {
                int abs = off * 8 + bitOff;
                int b0 = abs / 8;
                int b1 = (abs + bits + 7) / 8;
                ((Structure) c).insertBitFieldAt(b0, b1 - b0, abs - b0 * 8, base, bits, fname, null);
            }
            else {
                ((Union) c).addBitField(base, bits, fname, null);
            }
            return;
        }
        DataType dt = toType(tref, size);
        if (dt == null || size == 0) {
            return;
        }
        int len = dt.getLength() > 0 ? dt.getLength() : size;
        if (c instanceof Structure) {
            ((Structure) c).replaceAtOffset(off, dt, len, fname, null);
        }
        else {
            c.add(dt, len, fname, null);
        }
    }

    private void fillVtable(Structure s, Map<String, Object> v) {
        s.deleteAll();
        List<Object> slots = arr(v.get("slots"));
        int cur = s.isZeroLength() ? 0 : s.getLength();
        if (cur < 8 * slots.size()) {
            s.growStructure(8 * slots.size() - cur);
        }
        int i = 0;
        for (Object o : slots) {
            Map<String, Object> slot = obj(o);
            DataType target = VoidDataType.dataType;
            Object sym = slot.get("symbol");
            if (sym != null) {
                Function fn = findFunction(str(sym));
                if (fn != null) {
                    target = new FunctionDefinitionDataType(fn, false);
                }
            }
            String comment = slot.get("demangled") != null ? str(slot.get("demangled")) : null;
            s.replaceAtOffset(8 * i, new PointerDataType(target, 8, dtm), 8, str(slot.get("name")),
                comment);
            i++;
        }
    }

    private Function findFunction(String mangled) {
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol sym : st.getSymbols(mangled)) {
            Function fn = currentProgram.getFunctionManager().getFunctionAt(sym.getAddress());
            if (fn != null) {
                return fn;
            }
        }
        return null;
    }

    private DataType toType(Map<String, Object> t, int sizeHint) {
        String k = str(t.get("k"));
        switch (k) {
            case "void":
                return VoidDataType.dataType;
            case "prim": {
                int s = num(t.get("s"));
                if (Boolean.TRUE.equals(t.get("float"))) {
                    if (s == 4) return FloatDataType.dataType;
                    if (s == 8) return DoubleDataType.dataType;
                    return new ArrayDataType(Undefined1DataType.dataType, s, 1, dtm);
                }
                if (Boolean.TRUE.equals(t.get("bool")) && s == 1) {
                    return BooleanDataType.dataType;
                }
                if (Boolean.TRUE.equals(t.get("char"))) {
                    if (s == 1) return CharDataType.dataType;
                    if (s == 2) return WideChar16DataType.dataType;
                    if (s == 4) return WideChar32DataType.dataType;
                }
                return intType(s, Boolean.TRUE.equals(t.get("sign")));
            }
            case "ptr": {
                Map<String, Object> inner = obj(t.get("t"));
                String ik = str(inner.get("k"));
                DataType target;
                if (ik.equals("func") || ik.equals("opaque") || ik.equals("void")) {
                    target = VoidDataType.dataType;
                }
                else {
                    target = toType(inner, 0);
                    if (target == null) target = VoidDataType.dataType;
                }
                return new PointerDataType(target, 8, dtm);
            }
            case "arr": {
                int count = num(t.get("c"));
                DataType e = toType(obj(t.get("t")), 0);
                if (e == null || count <= 0 || e.getLength() <= 0) return null;
                return new ArrayDataType(e, count, e.getLength(), dtm);
            }
            case "enum": {
                DataType e = byName.get("enum:" + str(t.get("n")));
                return e != null ? e : intType(num(t.get("s")), true);
            }
            case "udt": {
                DataType d = byName.get(str(t.get("n")));
                if (d == null) {
                    warnings++;
                    printerr("missing type " + str(t.get("n")));
                }
                return d;
            }
            case "bytes":
                return new ArrayDataType(Undefined1DataType.dataType, num(t.get("s")), 1, dtm);
            default:
                return sizeHint > 0 ? new ArrayDataType(Undefined1DataType.dataType, sizeHint, 1, dtm)
                        : null;
        }
    }

    private DataType intType(int size, boolean signed) {
        switch (size) {
            case 1: return signed ? SignedByteDataType.dataType : ByteDataType.dataType;
            case 2: return signed ? ShortDataType.dataType : UnsignedShortDataType.dataType;
            case 4: return signed ? IntegerDataType.dataType : UnsignedIntegerDataType.dataType;
            case 8: return signed ? LongLongDataType.dataType : UnsignedLongLongDataType.dataType;
            case 16: return signed ? Integer16DataType.dataType : UnsignedInteger16DataType.dataType;
            default: return new ArrayDataType(Undefined1DataType.dataType, Math.max(size, 1), 1, dtm);
        }
    }

    // ------------------------------------------------------- "this" types
    private void applyThisTypes() throws Exception {
        int params = 0, vptrs = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Function fn = it.next();
            Namespace ns = fn.getParentNamespace();
            if (ns == null || ns.isGlobal()) continue;
            DataType cls = byName.get(ns.getName(true));
            if (!(cls instanceof Structure)) continue;
            if (fn.getParameterCount() == 0) continue;
            Parameter p0 = fn.getParameter(0);
            if (p0.isAutoParameter() || !"this".equals(p0.getName())) continue;
            try {
                p0.setDataType(new PointerDataType(cls, 8, dtm), SourceType.USER_DEFINED);
                params++;
            }
            catch (Exception ex) {
                warnings++;
            }
        }
        println("ie-pdb2linux: typed " + params + " explicit 'this' parameters (Ghidra types " +
            "auto 'this' parameters from the class structures by itself)");
    }

    // ---------------------------------------------------------- helpers
    /** "A::B<C::D>::E" -> {"/A/B<C::D>", "E"}; top-level names go to the root. */
    static String[] splitName(String q) {
        List<String> parts = new ArrayList<>();
        int depth = 0, start = 0;
        for (int i = 0; i < q.length(); i++) {
            char ch = q.charAt(i);
            if (ch == '<' || ch == '(') depth++;
            else if (ch == '>' || ch == ')') depth--;
            else if (ch == ':' && depth == 0 && i + 1 < q.length() && q.charAt(i + 1) == ':') {
                parts.add(q.substring(start, i));
                start = i + 2;
                i++;
            }
        }
        String last = q.substring(start);
        StringBuilder cat = new StringBuilder();
        for (String p : parts) {
            cat.append('/').append(p.replace('/', '_'));
        }
        return new String[] { cat.length() == 0 ? "/" : cat.toString(), last.replace('/', '_') };
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> obj(Object o) { return (Map<String, Object>) o; }

    @SuppressWarnings("unchecked")
    static List<Object> arr(Object o) { return o == null ? new ArrayList<>() : (List<Object>) o; }

    static String str(Object o) { return o == null ? null : o.toString(); }

    static int num(Object o) { return o == null ? 0 : ((Number) o).intValue(); }

    static List<String> strList(Object o) {
        List<String> out = new ArrayList<>();
        for (Object x : arr(o)) out.add(str(x));
        return out;
    }

    /** Small JSON parser (objects, arrays, strings, numbers, true/false/null). */
    static class Json {
        private final String s;
        private int p;

        Json(String s) { this.s = s; }

        Object parse() {
            ws();
            char c = s.charAt(p);
            if (c == '{') {
                Map<String, Object> m = new LinkedHashMap<>();
                p++;
                ws();
                if (s.charAt(p) == '}') { p++; return m; }
                while (true) {
                    ws();
                    String k = (String) parse();
                    ws();
                    p++; // ':'
                    m.put(k, parse());
                    ws();
                    if (s.charAt(p++) == '}') return m;
                }
            }
            if (c == '[') {
                List<Object> l = new ArrayList<>();
                p++;
                ws();
                if (s.charAt(p) == ']') { p++; return l; }
                while (true) {
                    l.add(parse());
                    ws();
                    if (s.charAt(p++) == ']') return l;
                }
            }
            if (c == '"') {
                StringBuilder b = new StringBuilder();
                p++;
                while (true) {
                    char ch = s.charAt(p++);
                    if (ch == '"') return b.toString();
                    if (ch == '\\') {
                        char e = s.charAt(p++);
                        switch (e) {
                            case 'n': b.append('\n'); break;
                            case 't': b.append('\t'); break;
                            case 'r': b.append('\r'); break;
                            case 'b': b.append('\b'); break;
                            case 'f': b.append('\f'); break;
                            case 'u': b.append((char) Integer.parseInt(s.substring(p, p + 4), 16)); p += 4; break;
                            default: b.append(e);
                        }
                    }
                    else {
                        b.append(ch);
                    }
                }
            }
            if (s.startsWith("true", p)) { p += 4; return Boolean.TRUE; }
            if (s.startsWith("false", p)) { p += 5; return Boolean.FALSE; }
            if (s.startsWith("null", p)) { p += 4; return null; }
            int st = p;
            while (p < s.length() && "+-0123456789.eE".indexOf(s.charAt(p)) >= 0) p++;
            return Double.parseDouble(s.substring(st, p));
        }

        private void ws() {
            while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++;
        }
    }
}
