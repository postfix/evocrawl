//! The requests a script makes: method, address, and the names and types of what it sends.
//!
//! One walk records what the script declares (names by scope, classes with their fields and
//! methods) and every call that may be a request. The calls are resolved after the walk, when all
//! declarations are known, within a budget: the work stays linear in the script.
//!
//! Only names and types leave this module. The text of a literal is used to read the address and
//! the method, and to tell the type of a string; it is not kept.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    Argument, AssignmentExpression, AssignmentTarget, AssignmentTargetPropertyIdentifier,
    AssignmentTargetPropertyProperty, BinaryOperator, BindingPattern, BlockStatement, CallExpression, CatchClause,
    Class, ComputedMemberExpression, Declaration, ExportDefaultDeclaration, ExportDefaultDeclarationKind,
    ExportNamedDeclaration, Expression, ForInStatement, ForOfStatement, ForStatement,
    ForStatementLeft, FormalParameter, FormalParameters, IdentifierReference, ImportDeclaration, LogicalOperator,
    MethodDefinition, MethodDefinitionKind, NewExpression, ObjectExpression, ObjectPattern, ObjectProperty,
    ObjectPropertyKind, PrivateFieldExpression, Program, PropertyDefinition, PropertyKey, PropertyKind, SimpleAssignmentTarget, SpreadElement, StaticMemberExpression,
    UnaryOperator, VariableDeclaration, VariableDeclarationKind, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use serde::{Deserialize, Serialize};

use crate::evo::api_model::{Body, FieldType, Media, ObservedCall, Shape, id_like, is_field_name, string_type};

/// Longest string that is read as an address or typed.
const MAX_TEXT: usize = 2048;
/// Longest string that is told apart as an email, a UUID or an address.
const MAX_TYPED: usize = 254;
/// Values read from one expression.
const MAX_NODES: usize = 128;
/// Levels of objects and arrays that are read.
const MAX_DEPTH: usize = 4;
/// Names, fields and members that are followed from one value to the next.
const MAX_FOLLOW: usize = 8;
/// Scopes that declare names which are searched outwards before the module's own.
const MAX_HOPS: usize = 64;
/// Calls of one script that are learned, of each [`kind_of`]. A later one is left as it is without
/// learning.
const MAX_SCRIPT_CALLS: usize = 1000;
/// Call sites whose object literals name the fields of one method's body.
const MAX_SITES: usize = 20;
/// Steps of resolving that one script may take: [`STEPS_PER_BYTE`] for each byte of it and
/// [`STEPS_BASE`], this many at most. When they are spent, the remaining calls are left as they are
/// without learning.
const READ_BUDGET: usize = 2_000_000;
const STEPS_PER_BYTE: usize = 4;
const STEPS_BASE: usize = 4_000;
/// Longest name (of an identifier, key, member, field or method) that is recorded. A longer one is
/// neither copied nor looked up: the script chooses its length, and may use it any number of times.
const MAX_NAME: usize = 256;
/// The mark of an unknown part of an address that may be the page's own origin, see
/// [`Resolver::may_be_own_origin`].
const SLOT: &str = "{param}";
/// The mark of every other unknown part of an address. In a path it is a [`SLOT`] like any other.
const DOUBT: &str = "{doubt}";
/// A value that was assigned and not read.
const UNREAD: Val = Val::Unknown;
/// Names passed to parameters that are kept, to be checked for a host; later ones are not checked.
const MAX_PASSED: usize = 10_000;
/// Methods that give their callback a value out of data.
/// The members of `location` that are part of the page's origin.
const ORIGIN_PARTS: [&str; 4] = ["origin", "protocol", "host", "hostname"];
const DATA_CALLBACKS: [&str; 9] = ["forEach", "map", "flatMap", "filter", "find", "some", "every", "reduce", "then"];

/// One request of a script, with the tag of the call that makes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(super) struct ScriptCall {
    pub kind: String,
    pub call: ObservedCall,
}

/// What the calls of one script say.
#[derive(Default)]
pub(super) struct Learned {
    pub calls: Vec<ScriptCall>,
    /// Spans of the literals that are the address of a call which is not a GET: the literal sweep
    /// must not record them as a GET.
    pub claimed: HashSet<(u32, u32)>,
    /// A limit or the budget left calls of the script out.
    pub cut: bool,
}

/// Where a call counts against the limits: reads and writes apart, and apart from both the calls to
/// an address that another host than the page's is written in, so that neither pushes writes out.
pub(super) fn kind_of(method: &str, foreign: bool) -> usize {
    2 * usize::from(foreign) + usize::from(!matches!(method, "GET" | "HEAD" | "OPTIONS"))
}

/// Is `address` written with another host than that of the page at `origin`?
pub(super) fn is_foreign(address: &str, origin: &str) -> bool {
    let absolute = ["http://", "https://", "//"].iter().any(|scheme| address.starts_with(scheme));
    absolute && !address.strip_prefix(origin).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

type Span = (u32, u32);

/// An expression reduced to what a request needs from it.
#[derive(Debug)]
enum Val {
    Str(String, Span),
    /// The properties (a spread or a computed key has no name).
    Obj(Vec<(Option<String>, Val)>),
    Scalar(FieldType),
    /// `JSON.stringify(x)`.
    Stringify(Box<Val>),
    /// `new URLSearchParams(x)`.
    Params(Box<Val>),
    FormData,
    /// A function: a callback, not data.
    Function,
    /// `this.name` outside a class: what it stands for is not known, and it may be a path prefix.
    Own,
    /// A name, with the scope that reads it.
    Ref(String, usize),
    /// `this.name` in a class.
    Field(usize, String),
    Member(Box<Val>, String),
    /// `a + b` or a template with slots, with the span of the template.
    Concat(Vec<Val>, Option<Span>),
    /// A class expression or a function that is called at once: the one class written in it.
    Holder(Span),
    /// `new X()` or `inject(X)`: an instance of what `X` holds.
    Instance(Box<Val>),
    /// `axios.create({baseURL})`, with that address; empty when it names none.
    Axios(Box<Val>),
    /// What a module of a bundle holds: `n(5)`, `require("./config")` or `import.meta.env`.
    Module,
    /// `value || "literal"` and `value ?? "literal"`.
    Or(Box<Val>, Box<Val>),
    Unknown,
}

#[derive(Default)]
struct Binding {
    /// Declarations with a value, parameters and assignments.
    bound: u32,
    /// A member of it is assigned.
    changed: bool,
    value: Option<Val>,
    /// A parameter of a function.
    parameter: bool,
    /// The method and the position of a parameter of a method.
    param: Option<Param>,
    /// Another script can import it.
    exported: bool,
    /// The object it holds gets fields after it is made, other than by a plain member.
    grown: bool,
    /// An import: what it holds is another module's.
    imported: bool,
    /// A parameter that a text may reach: a default, a caller's literal, or a value out of data.
    texted: bool,
    /// It was given a client with a base address.
    based: bool,
}

/// A parameter of a method: the index of the method in [`Facts::declared`], and the position.
type Param = (usize, usize);

struct Scope {
    parent: usize,
    /// The nearest outer scope that declares a name; set after the walk.
    outer: usize,
    names: HashMap<String, Binding>,
}

#[derive(Default)]
struct Field {
    assigned: u32,
    reads: u32,
    value: Option<Val>,
    /// Something else than an injection was assigned to it.
    texted: bool,
    /// The names that those injections are given.
    passed: Vec<(usize, String)>,
    based: bool,
}

#[derive(Default)]
struct ClassFacts {
    start: u32,
    fields: HashMap<String, Field>,
    methods: HashSet<String>,
    getters: HashSet<String>,
    /// `this` is used in a way that can read any field.
    open: bool,
    derived: bool,
}

/// A call that may be a request.
enum Pending {
    /// `fetch(url, options)`.
    Fetch { url: Val, options: Option<Val> },
    /// `receiver.post(url, data)` and its like.
    Verb { method: &'static str, url: Val, data: Option<Val>, config: Option<Val>, receiver: Val, object: Media },
    /// `axios(config)`, `axios(url, config)`, `x.request(config)` or `$.ajax(config)`.
    Config { kind: &'static str, first: Option<Val>, second: Option<Val>, receiver: Val, object: Media },
    /// `x.open(method, url)`, sent by the `x.send(body)` of the same function.
    Open { method: Val, url: Val, sent_by: Option<(usize, String)> },
}

/// Where a method is called with an object literal.
struct Site {
    class: Option<usize>,
    receiver: Receiver,
    method: String,
    /// The arguments; only object literals are kept.
    args: Vec<Option<Val>>,
}

enum Receiver {
    This,
    /// `this.name`.
    Field(String),
    /// A variable, with the scope that reads it.
    Name(usize, String),
    /// A member of something: what it holds is not known.
    Member,
    /// A value that is made on the spot (a call, `new`, a literal): never the instance of a method.
    Other,
}

/// What the walk records.
struct Facts {
    scopes: Vec<Scope>,
    classes: Vec<ClassFacts>,
    /// The classes that have a method of a name.
    methods: HashMap<String, Vec<usize>>,
    /// The class and name of each method definition.
    declared: Vec<(usize, String)>,
    /// How often a property of a name is read through something else than `this` of a class without
    /// a superclass: any such read may be a read of any field of that name.
    foreign: HashMap<String, u32>,
    /// `name.property` and `name['property']`: the scope, the name and the property.
    members: Vec<(usize, String, String)>,
    /// `name.property.sub`, likewise.
    deep: Vec<(usize, String, String, String)>,
    /// The roots of objects that get fields later (see [`Binding::grown`]).
    grown: Vec<(usize, String)>,
    /// `name.defaults.baseURL = value`.
    defaults: Vec<(usize, String, Option<Val>)>,
    /// The value of each name that is given one default base address.
    bases: HashMap<(usize, String), Val>,
    assigned: Vec<(usize, String, Option<Val>)>,
    changed: Vec<(usize, String)>,
    reads: Vec<(usize, String)>,
    calls: Vec<Pending>,
    sites: Vec<Site>,
    sent: HashMap<(usize, String), Val>,
    /// Properties that something is assigned to, other than as `this.name` in a class.
    written: HashSet<String>,
    /// Properties that an absolute address is assigned to.
    absolute: HashSet<String>,
    /// The function, the scope of its body and the names of its parameters.
    named: Vec<(String, usize, Vec<Option<String>>)>,
    /// The function and position that a literal naming a host is passed to.
    host_passed: HashSet<(String, usize)>,
    /// Keys that an object literal gives an absolute address.
    keyed: HashSet<String>,
    /// The function and position that a name is passed to, with the scope that reads the name.
    passed: HashSet<(String, usize, usize, String)>,
    /// Some client is made with a base address.
    has_base: bool,
    /// `x.baseURL = value` in another form than `x.defaults.baseURL`.
    stray_base: bool,
}

/// The requests of `program`.
pub(super) fn learn(program: &Program, origin: &str) -> Learned {
    let root = Scope { parent: 0, outer: 0, names: HashMap::new() };
    let facts = Facts {
        scopes: vec![root],
        classes: Vec::new(),
        methods: HashMap::new(),
        declared: Vec::new(),
        foreign: HashMap::new(),
        members: Vec::new(),
        deep: Vec::new(),
        grown: Vec::new(),
        defaults: Vec::new(),
        bases: HashMap::new(),
        assigned: Vec::new(),
        changed: Vec::new(),
        reads: Vec::new(),
        calls: Vec::new(),
        sites: Vec::new(),
        sent: HashMap::new(),
        written: HashSet::new(),
        absolute: HashSet::new(),
        named: Vec::new(),
        host_passed: HashSet::new(),
        keyed: HashSet::new(),
        passed: HashSet::new(),
        has_base: false,
        stray_base: false,
    };
    let mut walker = Walker {
        facts,
        scope: 0,
        function: 0,
        class: None,
        derived: false,
        constructor: false,
        method: None,
        naming: None,
        texted: HashSet::new(),
    };
    walker.visit_program(program);
    let mut facts = walker.facts;
    let budget = (program.span.end as usize).saturating_mul(STEPS_PER_BYTE).saturating_add(STEPS_BASE);
    let left = facts.settle(budget.min(READ_BUDGET));
    // names that were not all applied would resolve to what the script does not say
    if left == 0 {
        return Learned { cut: !facts.calls.is_empty(), ..Learned::default() };
    }
    Resolver::new(&facts, left, origin).resolve_all()
}

impl Facts {
    /// Apply what needs every declaration: the outer scopes, assignments and member writes. Each
    /// search of a scope takes a step of `budget`; what is left of it, 0 when it did not last.
    fn settle(&mut self, mut budget: usize) -> usize {
        for index in 1..self.scopes.len() {
            // a parent comes before its children, so its own link is set
            let parent = self.scopes[index].parent;
            self.scopes[index].outer = if self.scopes[parent].names.is_empty() { self.scopes[parent].outer } else { parent };
        }
        for (scope, name, value) in std::mem::take(&mut self.assigned) {
            let scope = self.charged(scope, &name, &mut budget);
            if budget == 0 {
                return 0;
            }
            let binding = self.scopes[scope.unwrap_or(0)].names.entry(name).or_default();
            binding.bound = binding.bound.saturating_add(1);
            binding.based |= is_based(value.as_ref());
            binding.value = value;
        }
        for (names, grown) in [(std::mem::take(&mut self.changed), false), (std::mem::take(&mut self.grown), true)] {
            for (scope, name) in names {
                let scope = self.charged(scope, &name, &mut budget);
                if budget == 0 {
                    return 0;
                }
                if let Some(binding) = scope.and_then(|scope| self.scopes[scope].names.get_mut(&name)) {
                    binding.changed |= !grown;
                    binding.grown |= grown;
                }
            }
        }
        let mut defaults: HashMap<(usize, String), (u32, Option<Val>)> = HashMap::new();
        for (scope, name, value) in std::mem::take(&mut self.defaults) {
            let scope = self.charged(scope, &name, &mut budget).unwrap_or(0);
            if budget == 0 {
                return 0;
            }
            let entry = defaults.entry((scope, name)).or_insert((0, None));
            *entry = (entry.0.saturating_add(1), value);
        }
        // one that was not read, or one of several, is unread
        self.bases = defaults
            .into_iter()
            .map(|(key, (count, value))| (key, value.filter(|_| count == 1).unwrap_or(UNREAD)))
            .collect();
        // parameters that a caller gives a host
        let mut reached: Vec<(String, usize)> = self.host_passed.iter().cloned().collect();
        for (function, position, scope, name) in std::mem::take(&mut self.passed) {
            let scope = self.charged(scope, &name, &mut budget).unwrap_or(0);
            if budget == 0 {
                return 0;
            }
            let value = self.scopes[scope].names.get(&name).and_then(|b| b.value.as_ref());
            if let Some(Val::Str(text, _)) = value {
                budget = budget.saturating_sub(text.len() / 32);
            }
            if matches!(value, Some(Val::Str(text, _)) if names_host(text)) {
                reached.push((function, position));
            }
        }
        let reached: HashSet<(String, usize)> = reached.into_iter().collect();
        for (function, scope, params) in std::mem::take(&mut self.named) {
            for (position, param) in params.into_iter().enumerate() {
                budget = budget.saturating_sub(1);
                if budget == 0 {
                    return 0;
                }
                if let Some(param) = param
                    && reached.contains(&(function.clone(), position))
                    && let Some(binding) = self.scopes[scope].names.get_mut(&param)
                {
                    binding.texted = true;
                }
            }
        }
        budget
    }

    /// [`Facts::declaring`], charged to `budget`.
    fn charged(&self, scope: usize, name: &str, budget: &mut usize) -> Option<usize> {
        let (found, searched) = self.declaring(scope, name);
        *budget = budget.saturating_sub(searched * (1 + name.len() / 32));
        found
    }

    /// The scope whose declaration of `name` a use in `scope` means, and the number of scopes that
    /// were searched for it.
    fn declaring(&self, mut scope: usize, name: &str) -> (Option<usize>, usize) {
        for hop in 1..=MAX_HOPS {
            if self.scopes[scope].names.contains_key(name) {
                return (Some(scope), hop);
            }
            if scope == 0 {
                return (None, hop);
            }
            scope = self.scopes[scope].outer;
        }
        (self.scopes[0].names.contains_key(name).then_some(0), MAX_HOPS + 1)
    }
}

/// `name`, if it is short enough to be recorded.
fn short(name: &str) -> Option<&str> {
    (name.len() <= MAX_NAME).then_some(name)
}

/// The name of the field `#name`.
fn private(name: &str) -> Option<String> {
    short(name).map(|name| format!("#{name}"))
}

/// The key of a property. A name that is too long is replaced by the empty one, which is no field
/// name either: the object is still seen to have a key that is data.
fn key_name(key: Option<std::borrow::Cow<'_, str>>) -> Option<String> {
    key.map(|name| short(&name).map(str::to_string).unwrap_or_default())
}

/// Does `call` make an HTTP client: `axios.create(…)`, or `x.create({baseURL})` of a renamed axios?
fn is_client_factory(call: &CallExpression) -> bool {
    let Expression::StaticMemberExpression(member) = &call.callee else { return false };
    let based = || {
        matches!(argument(call, 0), Some(Expression::ObjectExpression(config)) if config.properties.iter().any(|property| {
            matches!(property, ObjectPropertyKind::ObjectProperty(p) if p.key.static_name().is_some_and(|n| n == "baseURL"))
        }))
    };
    member.property.name == "create" && (is_member(&call.callee, "axios", "create") || based())
}

/// Is `id`, the one argument of `callee`, the literal id of a module of a bundle?
fn is_module_id(callee: &str, id: &Expression) -> bool {
    match id {
        Expression::NumericLiteral(_) => true,
        Expression::StringLiteral(s) => {
            let path = s.value.starts_with("./") || s.value.starts_with("../");
            path || ["require", "__webpack_require__"].contains(&callee) && !is_absolute(&s.value)
        }
        _ => false,
    }
}

/// Does `expr` write out an absolute address: itself, in a branch or in a part of a sum?
fn holds_absolute(expr: &Expression, depth: usize) -> bool {
    let holds = |expr| depth < MAX_DEPTH * 2 && holds_absolute(expr, depth + 1);
    match expr {
        Expression::ConditionalExpression(c) => holds(&c.consequent) || holds(&c.alternate),
        Expression::LogicalExpression(l) => holds(&l.left) || holds(&l.right),
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => holds(&b.left) || holds(&b.right),
        Expression::ParenthesizedExpression(p) => holds(&p.expression),
        expr => written_text(expr).is_some_and(is_absolute),
    }
}

/// Does `out`, the start of an address, end where its host is written?
fn at_host(out: &str) -> bool {
    let mut rest = out;
    while let Some(after) = rest.strip_prefix(SLOT) {
        rest = after;
    }
    rest = ["http:", "https:"].iter().find_map(|scheme| rest.strip_prefix(scheme)).unwrap_or(rest);
    rest = rest.strip_prefix("//").unwrap_or(rest);
    while let Some(after) = rest.strip_prefix(SLOT) {
        rest = after;
    }
    rest.is_empty()
}

/// Is `value` a client with a base address?
fn is_based(value: Option<&Val>) -> bool {
    matches!(value, Some(Val::Axios(base)) if !matches!(base.as_ref(), Val::Str(text, _) if text.is_empty()))
}

/// Is `text` written with a scheme or a host before its path?
fn is_absolute(text: &str) -> bool {
    text.starts_with("//") || text.starts_with('\\') || text.split(['/', '?', '#']).next().is_some_and(|first| first.contains(':'))
}

/// May `text` name a host: an absolute address, or words joined by dots?
fn names_host(text: &str) -> bool {
    let dotted = || {
        !text.starts_with(['/', '.'])
            && !text.contains(char::is_whitespace)
            && text.split_once('.').is_some_and(|(_, rest)| rest.starts_with(|c: char| c.is_ascii_alphabetic()))
    };
    is_absolute(text) || dotted()
}

/// The text that `expr` writes out, or the start of it.
fn written_text<'a>(expr: &'a Expression) -> Option<&'a str> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str()),
        Expression::TemplateLiteral(t) => t.quasis.first().map(|q| q.value.raw.as_str()),
        _ => None,
    }
}

// ── The walk ─────────────────────────────────────────────────────────────────

struct Walker {
    facts: Facts,
    scope: usize,
    /// The scope of the nearest function.
    function: usize,
    class: Option<usize>,
    /// The class has a superclass.
    derived: bool,
    constructor: bool,
    /// The method whose parameters the next function declares.
    method: Option<usize>,
    /// The name of the next function.
    naming: Option<String>,
    /// The parameters that a text may reach: the start of the list and the position, or
    /// [`usize::MAX`] for all of them.
    texted: HashSet<(u32, usize)>,
}

impl Walker {
    fn open_scope(&mut self) -> usize {
        let outside = self.scope;
        self.facts.scopes.push(Scope { parent: outside, outer: 0, names: HashMap::new() });
        self.scope = self.facts.scopes.len() - 1;
        outside
    }

    /// Run `inside` in the scope of a function with `params`.
    fn function_scope(&mut self, params: &FormalParameters, inside: impl FnOnce(&mut Self)) {
        let outside = self.open_scope();
        let function = std::mem::replace(&mut self.function, self.scope);
        let method = self.method.take();
        if let Some(name) = self.naming.take() {
            let plain = |p: &FormalParameter| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => short(&id.name).map(str::to_string),
                _ => None,
            };
            self.facts.named.push((name, self.scope, params.items.iter().map(plain).collect()));
        }
        for (position, param) in params.items.iter().enumerate() {
            let plain = matches!(param.pattern, BindingPattern::BindingIdentifier(_));
            for id in param.pattern.get_binding_identifiers() {
                let Some(name) = short(&id.name) else { continue };
                let binding = self.facts.scopes[self.scope].names.entry(name.to_string()).or_default();
                binding.bound += 1;
                // only a direct parameter is one
                binding.parameter = plain;
                binding.param = method.filter(|_| plain).map(|method| (method, position));
                binding.texted = param.initializer.is_some()
                    || self.texted.contains(&(params.span.start, position))
                    || self.texted.contains(&(params.span.start, usize::MAX));
            }
        }
        if let Some(rest) = &params.rest {
            for id in rest.rest.argument.get_binding_identifiers() {
                self.bind(self.scope, &id.name, None);
            }
        }
        inside(self);
        self.scope = outside;
        self.function = function;
    }

    fn block_scope(&mut self, inside: impl FnOnce(&mut Self)) {
        let outside = self.open_scope();
        inside(self);
        self.scope = outside;
    }

    fn bind(&mut self, scope: usize, name: &str, value: Option<Val>) {
        let Some(name) = short(name) else { return };
        let binding = self.facts.scopes[scope].names.entry(name.to_string()).or_default();
        binding.bound = binding.bound.saturating_add(1);
        binding.value = value;
    }

    /// The value of `expr`, reading at most `budget` expressions.
    fn val(&self, expr: &Expression, depth: usize, budget: &mut usize) -> Val {
        let Some(left) = budget.checked_sub(1) else { return Val::Unknown };
        *budget = left;
        match expr {
            Expression::StringLiteral(s) if s.value.len() <= MAX_TEXT => Val::Str(s.value.to_string(), (s.span.start, s.span.end)),
            Expression::TemplateLiteral(t) if t.quasis.iter().map(|q| q.value.raw.len()).sum::<usize>() <= MAX_TEXT => {
                let text = |i: usize| t.quasis[i].value.cooked.as_ref().map_or(t.quasis[i].value.raw.as_str(), |c| c.as_str()).to_string();
                let span = (t.span.start, t.span.end);
                if t.expressions.is_empty() {
                    return Val::Str(text(0), span);
                }
                let mut parts = vec![Val::Str(text(0), span)];
                for (i, expression) in t.expressions.iter().enumerate().take(*budget) {
                    parts.push(self.val(expression, depth, budget));
                    parts.push(Val::Str(text(i + 1), span));
                }
                Val::Concat(parts, Some(span))
            }
            Expression::BooleanLiteral(_) => Val::Scalar(FieldType::Boolean),
            Expression::NullLiteral(_) => Val::Scalar(FieldType::Null),
            Expression::NumericLiteral(n) if n.value.fract() == 0.0 => Val::Scalar(FieldType::Integer),
            Expression::NumericLiteral(_) => Val::Scalar(FieldType::Number),
            // minifiers write `true` as `!0`
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => Val::Scalar(FieldType::Boolean),
            Expression::ObjectExpression(object) if depth < MAX_DEPTH => Val::Obj(self.props(object, depth, budget)),
            Expression::Identifier(id) => self.named(&id.name),
            Expression::PrivateFieldExpression(m) => match (&m.object, self.class, private(&m.field.name)) {
                (Expression::ThisExpression(_), Some(class), Some(name)) => Val::Field(class, name),
                _ => Val::Unknown,
            },
            Expression::StaticMemberExpression(m) => {
                let Some(name) = short(&m.property.name) else { return Val::Unknown };
                match (&m.object, self.class) {
                    (Expression::MetaProperty(meta), _) if name == "env" && meta.meta.name == "import" => Val::Module,
                    (Expression::ThisExpression(_), Some(class)) => Val::Field(class, name.to_string()),
                    (Expression::ThisExpression(_), None) => Val::Own,
                    (object, _) => Val::Member(Box::new(self.val(object, depth, budget)), name.to_string()),
                }
            }
            // `cfg.api || "/api"`: the literal is what the script falls back to
            Expression::LogicalExpression(l)
                if l.operator != LogicalOperator::And
                    && matches!(l.right, Expression::StringLiteral(_) | Expression::TemplateLiteral(_)) =>
            {
                let left = self.val(&l.left, depth, budget);
                Val::Or(Box::new(left), Box::new(self.val(&l.right, depth, budget)))
            }
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                // the left side first, so a long chain runs out of budget and not of stack
                let left = self.val(&b.left, depth, budget);
                let right = self.val(&b.right, depth, budget);
                match left {
                    Val::Concat(mut parts, None) => {
                        parts.push(right);
                        Val::Concat(parts, None)
                    }
                    left => Val::Concat(vec![left, right], None),
                }
            }
            Expression::ParenthesizedExpression(p) => self.val(&p.expression, depth, budget),
            Expression::NewExpression(new) => self.constructed(new, depth, budget),
            Expression::CallExpression(call) => self.returned(call, depth, budget),
            Expression::ClassExpression(class) => Val::Holder((class.span.start, class.span.end)),
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_) => Val::Function,
            _ => Val::Unknown,
        }
    }

    fn constructed(&self, new: &NewExpression, depth: usize, budget: &mut usize) -> Val {
        let Expression::Identifier(id) = &new.callee else { return Val::Unknown };
        match id.name.as_str() {
            "URLSearchParams" => {
                let inner = new.arguments.first().and_then(Argument::as_expression).map_or(Val::Unknown, |e| self.val(e, depth, budget));
                Val::Params(Box::new(inner))
            }
            "FormData" => Val::FormData,
            name => Val::Instance(Box::new(self.named(name))),
        }
    }

    fn named(&self, name: &str) -> Val {
        short(name).map_or(Val::Unknown, |name| Val::Ref(name.to_string(), self.scope))
    }

    /// What a call returns, as far as its shape says it.
    fn returned(&self, call: &CallExpression, depth: usize, budget: &mut usize) -> Val {
        let first = argument(call, 0);
        if is_member(&call.callee, "JSON", "stringify") {
            return Val::Stringify(Box::new(first.map_or(Val::Unknown, |e| self.val(e, depth, budget))));
        }
        if is_client_factory(call) {
            let absent = || Val::Str(String::new(), (0, 0));
            let base = match first {
                None => absent(),
                Some(Expression::ObjectExpression(config)) => {
                    let mut spread = false;
                    let mut base = None;
                    for property in &config.properties {
                        match property {
                            ObjectPropertyKind::ObjectProperty(p) if p.key.static_name().is_some_and(|n| n == "baseURL") => {
                                base = Some(self.val(&p.value, depth, budget));
                            }
                            ObjectPropertyKind::ObjectProperty(p) if !p.computed => {}
                            _ => spread = true,
                        }
                    }
                    base.unwrap_or_else(|| if spread { Val::Unknown } else { absent() })
                }
                // a configuration that is made elsewhere may hold one
                Some(config) => Val::Member(Box::new(self.val(config, depth, budget)), "baseURL".to_string()),
            };
            return Val::Axios(Box::new(base));
        }
        // `"".concat(API, "/users/")`, as templates are compiled: read as `+`
        if let Expression::StaticMemberExpression(member) = &call.callee
            && member.property.name == "concat"
        {
            let mut parts = match self.val(&member.object, depth, budget) {
                text @ Val::Str(..) => vec![text],
                Val::Concat(parts, None) => parts,
                _ => return Val::Unknown,
            };
            for argument in &call.arguments {
                if *budget == 0 {
                    parts.push(Val::Unknown);
                    break;
                }
                parts.push(argument.as_expression().map_or(Val::Unknown, |e| self.val(e, depth, budget)));
            }
            return Val::Concat(parts, None);
        }
        if matches!(
            call.callee.without_parentheses(),
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        ) {
            return Val::Holder((call.span.start, call.span.end));
        }
        if let (1, Some(id), Expression::Identifier(callee)) = (call.arguments.len(), first, &call.callee)
            && is_module_id(&callee.name, id)
        {
            return Val::Module;
        }
        match (call.arguments.len(), first) {
            (1, Some(Expression::Identifier(id))) => Val::Instance(Box::new(self.named(&id.name))),
            _ => Val::Unknown,
        }
    }

    /// The properties of an object literal, as far as `budget` reaches.
    fn props(&self, object: &ObjectExpression, depth: usize, budget: &mut usize) -> Vec<(Option<String>, Val)> {
        let mut out = Vec::new();
        for property in &object.properties {
            if *budget == 0 {
                out.push((None, Val::Unknown));
                break;
            }
            match property {
                ObjectPropertyKind::ObjectProperty(p) if !p.computed && p.kind == PropertyKind::Init => {
                    let name = key_name(p.key.static_name());
                    out.push((name, self.val(&p.value, depth + 1, budget)));
                }
                // a spread or a computed key costs as much as a value, so the list stays within
                // the budget
                _ => {
                    *budget -= 1;
                    out.push((None, Val::Unknown));
                }
            }
        }
        out
    }

    fn whole_of_call(&self, call: &CallExpression) -> Val {
        self.returned(call, 0, &mut { MAX_NODES })
    }

    fn whole(&self, expr: &Expression) -> Val {
        self.val(expr, 0, &mut { MAX_NODES })
    }

    fn arg(&self, call: &CallExpression, index: usize) -> Option<Val> {
        argument(call, index).map(|e| self.whole(e))
    }

    /// Record the call if it may be a request, and where a method is given an object literal.
    #[inline(never)]
    fn note_call(&mut self, call: &CallExpression) {
        match &call.callee {
            Expression::Identifier(id) if id.name == "fetch" => self.note_fetch(call),
            Expression::Identifier(id) if id.name == "axios" => {
                let receiver = self.named("axios");
                self.note_config("axios", self.arg(call, 0), self.arg(call, 1), receiver, Media::Json);
            }
            Expression::StaticMemberExpression(member) => self.note_member_call(call, member),
            _ => self.note_request_object(call),
        }
    }

    /// `anything({url, method, data})`, as wrappers of a client are called: the object alone says
    /// that it is a request.
    fn note_request_object(&mut self, call: &CallExpression) {
        let Some(Expression::ObjectExpression(object)) = argument(call, 0) else { return };
        let has = |wanted: &str| {
            object.properties.iter().any(|property| {
                matches!(property, ObjectPropertyKind::ObjectProperty(p) if p.key.static_name().is_some_and(|n| n == wanted))
            })
        };
        if has("url") && (has("method") || has("type") || has("data")) {
            self.note_config("request", None, self.arg(call, 0), Val::Unknown, Media::Json);
        }
    }

    fn note_fetch(&mut self, call: &CallExpression) {
        if let Some(url) = self.arg(call, 0) {
            let options = self.arg(call, 1);
            self.facts.calls.push(Pending::Fetch { url, options });
        }
    }

    fn note_config(&mut self, kind: &'static str, first: Option<Val>, second: Option<Val>, receiver: Val, object: Media) {
        self.facts.calls.push(Pending::Config { kind, first, second, receiver, object });
    }

    #[inline(never)]
    fn note_member_call(&mut self, call: &CallExpression, member: &StaticMemberExpression) {
        let name = member.property.name.as_str();
        let on = match &member.object {
            Expression::Identifier(id) => short(&id.name).unwrap_or(""),
            _ => "",
        };
        let jquery = on == "$" || on == "jQuery";
        if on == "Object"
            && name == "assign"
            && let Some(Expression::Identifier(target)) = argument(call, 0)
            && let Some(target) = short(&target.name)
        {
            self.facts.grown.push((self.scope, target.to_string()));
        }
        if on == "Object" && name == "assign" {
            for source in call.arguments.iter().skip(1).filter_map(Argument::as_expression) {
                if let Expression::ObjectExpression(object) = source {
                    for property in &object.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = property
                            && let Some(key) = p.key.static_name()
                        {
                            self.written_property(&key, Some(&p.value));
                        }
                    }
                }
            }
        }
        if on == "Object"
            && name == "defineProperty"
            && let Some(Expression::StringLiteral(key)) = argument(call, 1)
        {
            self.written_property(&key.value, None);
        }
        self.note_site(call, member, name);
        if name == "fetch" && ["window", "self", "globalThis"].contains(&on) {
            return self.note_fetch(call);
        }
        if name == "ajax" && jquery {
            return self.note_config("ajax", None, self.arg(call, 0), Val::Unknown, Media::Form);
        }
        if name == "request" {
            let receiver = self.whole(&member.object);
            return self.note_config("axios.request", None, self.arg(call, 0), receiver, Media::Json);
        }
        if name == "open" && call.arguments.len() >= 2 {
            let (Some(method), Some(url)) = (self.arg(call, 0), self.arg(call, 1)) else { return };
            let sent_by = (!on.is_empty()).then(|| (self.function, on.to_string()));
            self.facts.calls.push(Pending::Open { method, url, sent_by });
            return;
        }
        if name == "send" && !on.is_empty() {
            let value = self.arg(call, 0).unwrap_or(Val::Scalar(FieldType::Null));
            self.facts.sent.entry((self.function, on.to_string())).or_insert(value);
            return;
        }
        let method = match name {
            "get" => "GET",
            "post" => "POST",
            "put" => "PUT",
            "patch" => "PATCH",
            "delete" => "DELETE",
            "head" => "HEAD",
            _ => return self.note_request_object(call),
        };
        // only what can name an address: a `map.get(1)` is not read at all
        if !matches!(
            argument(call, 0),
            Some(
                Expression::StringLiteral(_)
                    | Expression::TemplateLiteral(_)
                    | Expression::Identifier(_)
                    | Expression::StaticMemberExpression(_)
                    | Expression::PrivateFieldExpression(_)
                    | Expression::BinaryExpression(_)
                    | Expression::LogicalExpression(_)
                    | Expression::CallExpression(_)
            )
        ) {
            return self.note_request_object(call);
        }
        let Some(url) = self.arg(call, 0) else { return };
        let data = self.arg(call, 1);
        let config = self.arg(call, 2);
        let receiver = self.whole(&member.object);
        let object = if jquery { Media::Form } else { Media::Json };
        self.facts.calls.push(Pending::Verb { method, url, data, config, receiver, object });
    }

    fn note_site(&mut self, call: &CallExpression, member: &StaticMemberExpression, name: &str) {
        let literal = |a: &Argument| matches!(a.as_expression(), Some(Expression::ObjectExpression(_)));
        // the values of these are read into those around them: keeping them too would copy a text
        // once for each level of a nest
        if ["create", "stringify", "concat"].contains(&name) || !call.arguments.iter().any(literal) {
            return;
        }
        let Some(name) = short(name) else { return };
        let receiver = match &member.object {
            Expression::ThisExpression(_) => Receiver::This,
            Expression::StaticMemberExpression(m) if matches!(m.object, Expression::ThisExpression(_)) => {
                short(&m.property.name).map_or(Receiver::Other, |name| Receiver::Field(name.to_string()))
            }
            Expression::Identifier(id) => {
                short(&id.name).map_or(Receiver::Other, |name| Receiver::Name(self.scope, name.to_string()))
            }
            Expression::StaticMemberExpression(_) => Receiver::Member,
            _ => Receiver::Other,
        };
        let args = call.arguments.iter().map(|a| a.as_expression().filter(|_| literal(a)).map(|e| self.whole(e))).collect();
        self.facts.sites.push(Site { class: self.class, receiver, method: name.to_string(), args });
    }

    /// The value that an assignment or a declaration gives a name, if it can matter later.
    fn kept(&self, expr: &Expression) -> Option<Val> {
        match self.whole(expr) {
            Val::Unknown | Val::Scalar(_) | Val::Function => None,
            value => Some(value),
        }
    }

    /// `this.name = value`.
    fn set_field(&mut self, name: &str, value: Option<Val>, from: Option<&Expression>) {
        let (Some(class), Some(name)) = (self.class, short(name)) else { return };
        let passed = from.and_then(|from| self.injection(from));
        let field = self.facts.classes[class].fields.entry(name.to_string()).or_default();
        field.assigned = field.assigned.saturating_add(1);
        field.based |= is_based(value.as_ref());
        match passed {
            Some(passed) => field.passed.extend(passed),
            None => field.texted = true,
        }
        if value.is_some() {
            field.value = value;
        }
    }

    /// The name that `expr` passes, if it is an injection: a call that is given exactly one name.
    fn injection(&self, expr: &Expression) -> Option<Vec<(usize, String)>> {
        let Expression::CallExpression(call) = expr else { return None };
        let [Argument::Identifier(id)] = call.arguments.as_slice() else { return None };
        Some(vec![(self.scope, short(&id.name)?.to_string())])
    }

    /// Something is assigned to the property `name`, through something else than `this` in a class.
    fn written_property(&mut self, name: &str, value: Option<&Expression>) {
        let Some(name) = short(name) else { return };
        if value.and_then(written_text).is_some_and(is_absolute) {
            self.facts.absolute.insert(name.to_string());
        }
        self.facts.written.insert(name.to_string());
    }

    /// The next function is called `name`, if `value` is one.
    fn name_function(&mut self, name: &str, value: &Expression) {
        if matches!(value, Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) {
            self.naming = short(name).map(str::to_string);
        }
    }

    /// What the arguments of a call give the parameters of the function that it names.
    fn note_passed(&mut self, call: &CallExpression) {
        let mut callee = call.callee.without_parentheses();
        let name = match callee {
            Expression::Identifier(id) => short(&id.name),
            Expression::StaticMemberExpression(member) => short(&member.property.name),
            _ => None,
        };
        let data = matches!(callee, Expression::StaticMemberExpression(m) if DATA_CALLBACKS.contains(&m.property.name.as_str()));
        if let Expression::SequenceExpression(sequence) = callee
            && let Some(last) = sequence.expressions.last()
        {
            callee = last;
        }
        let called = match callee {
            Expression::FunctionExpression(f) => Some(f.params.span.start),
            Expression::ArrowFunctionExpression(f) => Some(f.params.span.start),
            _ => None,
        };
        for (position, argument) in call.arguments.iter().enumerate().filter_map(|(i, a)| Some((i, a.as_expression()?))) {
            match argument {
                Expression::FunctionExpression(f) if data => {
                    self.texted.insert((f.params.span.start, usize::MAX));
                }
                Expression::ArrowFunctionExpression(f) if data => {
                    self.texted.insert((f.params.span.start, usize::MAX));
                }
                Expression::Identifier(id) => {
                    let Some(passed) = short(&id.name) else { continue };
                    // `values.forEach(send)`
                    if data {
                        self.facts.host_passed.insert((passed.to_string(), 0));
                    }
                    if let Some(called) = called {
                        // the name is read where it is passed
                        self.facts.passed.insert((format!("#{called}"), position, self.scope, passed.to_string()));
                    } else if let Some(name) = name
                        && self.facts.passed.len() < MAX_PASSED
                    {
                        self.facts.passed.insert((name.to_string(), position, self.scope, passed.to_string()));
                    }
                }
                argument if written_text(argument).is_some_and(names_host) => {
                    if let Some(called) = called {
                        self.texted.insert((called, position));
                    } else if let Some(name) = name {
                        self.facts.host_passed.insert((name.to_string(), position));
                    }
                }
                _ => {}
            }
        }
        // a function that is called where it stands is known by its place
        if let Some(called) = called {
            self.naming = Some(format!("#{called}"));
        }
    }

    /// A method of `class`; its parameters are those of the next function.
    fn declare_method(&mut self, class: usize, name: &str) {
        let Some(name) = short(name) else { return };
        if self.facts.classes[class].methods.insert(name.to_string()) {
            self.facts.methods.entry(name.to_string()).or_default().push(class);
        }
        self.method = Some(self.facts.declared.len());
        self.facts.declared.push((class, name.to_string()));
    }

    /// A property of `name` is read through something else than a field of `this`.
    fn foreign_read(&mut self, name: &str) {
        if let Some(name) = short(name) {
            let reads = self.facts.foreign.entry(name.to_string()).or_default();
            *reads = reads.saturating_add(1);
        }
    }

    /// A read of the property `property` of `object`.
    fn member_read(&mut self, object: &Expression, property: &str) {
        let Some(property) = short(property) else { return };
        match (object, self.class) {
            (Expression::ThisExpression(_), Some(class)) => {
                let field = self.facts.classes[class].fields.entry(property.to_string()).or_default();
                field.reads = field.reads.saturating_add(1);
                // a superclass may have declared the field
                if self.derived {
                    self.foreign_read(property);
                }
            }
            (object, _) => {
                match object {
                    Expression::Identifier(id) => {
                        if let Some(name) = short(&id.name) {
                            self.facts.members.push((self.scope, name.to_string(), property.to_string()));
                        }
                    }
                    Expression::StaticMemberExpression(m) => {
                        if let Expression::Identifier(id) = &m.object
                            && let (Some(name), Some(first)) = (short(&id.name), short(&m.property.name))
                        {
                            self.facts.deep.push((self.scope, name.to_string(), first.to_string(), property.to_string()));
                        }
                    }
                    _ => {}
                }
                self.foreign_read(property);
            }
        }
    }

    /// `this` is used so that any field of the class may be read.
    fn open_class(&mut self) {
        if let Some(class) = self.class {
            self.facts.classes[class].open = true;
        }
    }

    fn loop_left(&mut self, left: &ForStatementLeft) {
        if let ForStatementLeft::VariableDeclaration(declaration) = left {
            for declarator in &declaration.declarations {
                for id in declarator.id.get_binding_identifiers() {
                    self.bind(self.scope, &id.name, None);
                }
            }
        }
    }
}

impl<'a> Visit<'a> for Walker {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.note_call(it);
        self.note_passed(it);
        if is_client_factory(it) && is_based(Some(&self.whole_of_call(it))) {
            self.facts.has_base = true;
        }
        // `__publicField(this, "name", value)`: a class field as build tools lower it, known by
        // its shape, since a minifier renames the helper
        if self.constructor
            && matches!(it.callee, Expression::Identifier(_))
            && it.arguments.len() == 3
            && matches!(argument(it, 0), Some(Expression::ThisExpression(_)))
            && let (Some(Expression::StringLiteral(name)), Some(value)) = (argument(it, 1), argument(it, 2))
        {
            let value = self.kept(value);
            self.set_field(&name.value, value, argument(it, 2));
        } else if it.arguments.iter().any(|a| matches!(a.as_expression(), Some(Expression::ThisExpression(_)))) {
            self.open_class();
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_expression(&mut self, it: &Expression<'a>) {
        match it {
            Expression::FunctionExpression(f) => {
                self.function_scope(&f.params, |walker| walk::walk_expression(walker, it));
            }
            Expression::ArrowFunctionExpression(arrow) => {
                self.function_scope(&arrow.params, |walker| walk::walk_expression(walker, it));
            }
            _ => walk::walk_expression(self, it),
        }
    }

    fn visit_declaration(&mut self, it: &Declaration<'a>) {
        match it {
            Declaration::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    self.bind(self.scope, &id.name, None);
                    self.naming = short(&id.name).map(str::to_string);
                }
                self.function_scope(&f.params, |walker| walk::walk_declaration(walker, it));
            }
            _ => walk::walk_declaration(self, it),
        }
    }

    fn visit_export_default_declaration(&mut self, it: &ExportDefaultDeclaration<'a>) {
        match &it.declaration {
            ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    self.bind(self.scope, &id.name, None);
                }
                self.function_scope(&f.params, |walker| walk::walk_export_default_declaration(walker, it));
            }
            _ => walk::walk_export_default_declaration(self, it),
        }
    }

    /// `this` in a method of an object literal means that object, not the class around it.
    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Some(name) = it.key.static_name()
            && let Some(name) = short(&name)
        {
            if holds_absolute(&it.value, 0) {
                self.facts.keyed.insert(name.to_string());
            }
            self.name_function(name, &it.value);
        }
        if matches!(it.value, Expression::FunctionExpression(_)) {
            let outside = self.class.take();
            walk::walk_object_property(self, it);
            self.class = outside;
        } else {
            walk::walk_object_property(self, it);
        }
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        walk::walk_export_named_declaration(self, it);
        // `export {name}` is a read of the name; a declaration that is exported is not
        if let Some(Declaration::VariableDeclaration(declaration)) = &it.declaration {
            for declarator in &declaration.declarations {
                for id in declarator.id.get_binding_identifiers() {
                    if let Some(binding) = self.facts.scopes[self.scope].names.get_mut(id.name.as_str()) {
                        binding.exported = true;
                    }
                }
            }
        }
    }

    fn visit_object_pattern(&mut self, it: &ObjectPattern<'a>) {
        for property in &it.properties {
            if let Some(name) = property.key.static_name() {
                self.foreign_read(&name);
            }
        }
        walk::walk_object_pattern(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&it.id, &it.init) {
            self.name_function(&id.name, init);
        }
        // `const self = this` hands the object on
        if matches!(it.init, Some(Expression::ThisExpression(_))) && matches!(it.id, BindingPattern::BindingIdentifier(_)) {
            self.open_class();
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if it.arguments.iter().any(|a| matches!(a.as_expression(), Some(Expression::ThisExpression(_)))) {
            self.open_class();
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_assignment_target_property_property(&mut self, it: &AssignmentTargetPropertyProperty<'a>) {
        if let Some(name) = it.name.static_name() {
            self.foreign_read(&name);
        }
        walk::walk_assignment_target_property_property(self, it);
    }

    fn visit_block_statement(&mut self, it: &BlockStatement<'a>) {
        self.block_scope(|walker| walk::walk_block_statement(walker, it));
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        self.block_scope(|walker| walk::walk_for_statement(walker, it));
    }

    fn visit_spread_element(&mut self, it: &SpreadElement<'a>) {
        if matches!(it.argument, Expression::ThisExpression(_)) {
            self.open_class();
        }
        walk::walk_spread_element(self, it);
    }

    fn visit_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        if matches!(it.right, Expression::ThisExpression(_)) {
            self.open_class();
        }
        self.block_scope(|walker| {
            walker.loop_left(&it.left);
            walk::walk_for_in_statement(walker, it);
        });
    }

    fn visit_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        self.block_scope(|walker| {
            walker.loop_left(&it.left);
            walk::walk_for_of_statement(walker, it);
        });
    }

    fn visit_catch_clause(&mut self, it: &CatchClause<'a>) {
        self.block_scope(|walker| {
            if let Some(param) = &it.param {
                for id in param.pattern.get_binding_identifiers() {
                    walker.bind(walker.scope, &id.name, None);
                }
            }
            walk::walk_catch_clause(walker, it);
        });
    }

    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        for specifier in it.specifiers.iter().flatten() {
            self.bind(self.scope, &specifier.local().name, None);
            if let Some(binding) = self.facts.scopes[self.scope].names.get_mut(specifier.local().name.as_str()) {
                binding.imported = true;
            }
        }
    }

    fn visit_variable_declaration(&mut self, it: &VariableDeclaration<'a>) {
        for declarator in &it.declarations {
            // `const {[key]: x, ...rest} = this`
            if matches!(declarator.init, Some(Expression::ThisExpression(_)))
                && let BindingPattern::ObjectPattern(pattern) = &declarator.id
                && (pattern.rest.is_some() || pattern.properties.iter().any(|p| p.computed))
            {
                self.open_class();
            }
        }
        let scope = if it.kind == VariableDeclarationKind::Var { self.function } else { self.scope };
        for declarator in &it.declarations {
            // `const {apiUrl} = window.config` is `window.config.apiUrl`
            if let (BindingPattern::ObjectPattern(pattern), Some(init @ (Expression::Identifier(_) | Expression::StaticMemberExpression(_)))) =
                (&declarator.id, &declarator.init)
            {
                for property in &pattern.properties {
                    if let BindingPattern::BindingIdentifier(id) = &property.value
                        && !property.computed
                        && let Some(key) = property.key.static_name()
                        && let Some(key) = short(&key)
                    {
                        let value = Val::Member(Box::new(self.whole(init)), key.to_string());
                        self.bind(scope, &id.name, Some(value));
                    } else {
                        for id in property.value.get_binding_identifiers() {
                            self.bind(scope, &id.name, None);
                        }
                    }
                }
                if let Some(rest) = &pattern.rest {
                    for id in rest.argument.get_binding_identifiers() {
                        self.bind(scope, &id.name, None);
                    }
                }
                continue;
            }
            let mut value = match (&declarator.id, &declarator.init) {
                (BindingPattern::BindingIdentifier(_), Some(init)) => self.kept(init),
                _ => None,
            };
            for id in declarator.id.get_binding_identifiers() {
                if declarator.init.is_some() {
                    self.bind(scope, &id.name, value.take());
                } else {
                    // `var x;` declares the name and gives it nothing
                    if let Some(name) = short(&id.name) {
                        self.facts.scopes[scope].names.entry(name.to_string()).or_default();
                    }
                }
            }
        }
        walk::walk_variable_declaration(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let plain = it.operator.is_assign();
        if matches!(it.right, Expression::ThisExpression(_)) {
            self.open_class();
        }
        if let Some(member) = it.left.as_member_expression()
            && let Some(name) = member.static_property_name()
            && !(matches!(member.object(), Expression::ThisExpression(_)) && self.class.is_some())
            && written_text(&it.right).is_some_and(is_absolute)
        {
            self.written_property(name, Some(&it.right));
        }
        if let Some(member) = it.left.as_member_expression()
            && let Some(name) = member.static_property_name()
        {
            self.name_function(name, &it.right);
        }
        match &it.left {
            AssignmentTarget::PrivateFieldExpression(m) if matches!(m.object, Expression::ThisExpression(_)) => {
                let value = if plain && self.constructor { self.kept(&it.right) } else { None };
                if let Some(name) = private(&m.field.name) {
                    let from = (plain && self.constructor).then_some(&it.right);
                    self.set_field(&name, value, from);
                }
                return self.visit_expression(&it.right);
            }
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let value = if plain { self.kept(&it.right) } else { None };
                if let Some(name) = short(&id.name) {
                    self.facts.assigned.push((self.scope, name.to_string(), value));
                }
                return self.visit_expression(&it.right);
            }
            AssignmentTarget::StaticMemberExpression(m) if matches!(m.object, Expression::ThisExpression(_)) => {
                let value = if plain && self.constructor { self.kept(&it.right) } else { None };
                let from = (plain && self.constructor).then_some(&it.right);
                self.set_field(&m.property.name, value, from);
                return self.visit_expression(&it.right);
            }
            left => {
                if let Some(Expression::Identifier(object)) = left.as_member_expression().map(|m| m.object())
                    && let Some(name) = short(&object.name)
                {
                    self.facts.changed.push((self.scope, name.to_string()));
                }
                // `a.b.c = value`: the object that `a` holds gets fields below it
                if let Some(mut object) = left.as_member_expression().map(|m| m.object())
                    && object.as_member_expression().is_some()
                {
                    while let Some(member) = object.as_member_expression() {
                        object = member.object();
                    }
                    if let Expression::Identifier(root) = object
                        && let Some(name) = short(&root.name)
                    {
                        self.facts.grown.push((self.scope, name.to_string()));
                    }
                }
                if let AssignmentTarget::StaticMemberExpression(m) = left
                    && m.property.name == "baseURL"
                    && !matches!(&m.object, Expression::StaticMemberExpression(o)
                        if o.property.name == "defaults" && matches!(o.object, Expression::Identifier(_)))
                {
                    self.facts.stray_base = true;
                }
                if let AssignmentTarget::StaticMemberExpression(m) = left
                    && m.property.name == "defaults"
                {
                    self.facts.stray_base = true;
                }
                // `axios.defaults.baseURL = value`
                if let AssignmentTarget::StaticMemberExpression(m) = left
                    && m.property.name == "baseURL"
                    && let Expression::StaticMemberExpression(defaults) = &m.object
                    && defaults.property.name == "defaults"
                    && let Expression::Identifier(object) = &defaults.object
                    && let Some(name) = short(&object.name)
                {
                    let value = if plain { self.kept(&it.right) } else { None };
                    self.facts.defaults.push((self.scope, name.to_string(), value));
                }
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_simple_assignment_target(&mut self, it: &SimpleAssignmentTarget<'a>) {
        // every form of writing a member passes here
        if let Some(member) = it.as_member_expression() {
            let own = matches!(member.object(), Expression::ThisExpression(_));
            if own
                && let SimpleAssignmentTarget::PrivateFieldExpression(m) = it
                && let Some(name) = private(&m.field.name)
            {
                self.set_field(&name, None, None);
            }
            match member.static_property_name() {
                // `this.name = …` does not come here: every other form fills the field with what is
                // not told
                Some(name) if own && self.class.is_some() => self.set_field(name, None, None),
                Some(name) => self.written_property(name, None),
                // `env[key] = value`
                None => {
                    if let Expression::Identifier(object) = member.object() {
                        self.written_property(&object.name, None);
                    }
                }
            }
        }
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = it
            && let Some(name) = short(&id.name)
        {
            self.facts.assigned.push((self.scope, name.to_string(), None));
        }
        walk::walk_simple_assignment_target(self, it);
    }

    fn visit_assignment_target_property_identifier(&mut self, it: &AssignmentTargetPropertyIdentifier<'a>) {
        if let Some(name) = short(&it.binding.name) {
            self.facts.assigned.push((self.scope, name.to_string(), None));
            self.foreign_read(name);
        }
        walk::walk_assignment_target_property_identifier(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if let Some(name) = short(&it.name) {
            self.facts.reads.push((self.scope, name.to_string()));
        }
    }

    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        self.member_read(&it.object, &it.property.name);
        walk::walk_static_member_expression(self, it);
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        // `x['name']` reads the property `name`; `x[key]` leaves the reference to `x` uncounted
        // as a member, so no property of a constant `x` is then taken as unread
        if let Expression::StringLiteral(key) = &it.expression {
            match &it.object {
                // a field that is read by its name counts as read by something else
                Expression::ThisExpression(_) => self.foreign_read(&key.value),
                object => self.member_read(object, &key.value),
            }
        } else if matches!(it.object, Expression::ThisExpression(_))
            && !matches!(it.expression, Expression::NumericLiteral(_))
        {
            self.open_class();
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_private_field_expression(&mut self, it: &PrivateFieldExpression<'a>) {
        if let (Expression::ThisExpression(_), Some(class), Some(name)) = (&it.object, self.class, private(&it.field.name)) {
            let field = self.facts.classes[class].fields.entry(name).or_default();
            field.reads = field.reads.saturating_add(1);
        } else if let Some(name) = private(&it.field.name) {
            self.foreign_read(&name);
        }
        walk::walk_private_field_expression(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        let index = self.facts.classes.len();
        // classes are entered in the order of their first byte
        let derived = it.super_class.is_some();
        self.facts.classes.push(ClassFacts { start: it.span.start, derived, ..ClassFacts::default() });
        // the name of a class expression is its own, not one of the scope around it
        if it.is_declaration()
            && let Some(id) = &it.id
        {
            self.bind(self.scope, &id.name, Some(Val::Holder((it.span.start, it.span.end))));
        }
        let outside = self.class.replace(index);
        let derived = std::mem::replace(&mut self.derived, it.super_class.is_some());
        walk::walk_class(self, it);
        self.class = outside;
        self.derived = derived;
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        let constructor = it.kind == MethodDefinitionKind::Constructor;
        if it.kind == MethodDefinitionKind::Method
            && !it.computed
            && let (Some(class), Some(name)) = (self.class, it.key.static_name())
        {
            self.declare_method(class, &name);
        }
        let getter = match &it.key {
            PropertyKey::PrivateIdentifier(id) => private(&id.name),
            key => key.static_name().map(std::borrow::Cow::into_owned),
        };
        if it.kind == MethodDefinitionKind::Get
            && let (Some(class), Some(name)) = (self.class, getter)
        {
            self.facts.classes[class].getters.insert(name);
        }
        if it.kind == MethodDefinitionKind::Method
            && let Some(name) = it.key.static_name()
        {
            self.naming = short(&name).map(str::to_string);
        }
        let outside = std::mem::replace(&mut self.constructor, constructor);
        self.function_scope(&it.value.params, |walker| walk::walk_method_definition(walker, it));
        self.constructor = outside;
    }

    fn visit_property_definition(&mut self, it: &PropertyDefinition<'a>) {
        let name = match &it.key {
            PropertyKey::PrivateIdentifier(id) => private(&id.name).map(std::borrow::Cow::Owned),
            key => key.static_name(),
        };
        if let (Some(class), Some(name), Some(value)) = (self.class, name, &it.value) {
            if matches!(value, Expression::ArrowFunctionExpression(_)) {
                self.declare_method(class, &name);
            }
            let kept = self.kept(value);
            self.set_field(&name, kept, Some(value));
            self.name_function(&name, value);
        }
        walk::walk_property_definition(self, it);
    }
}

// ── Resolving ────────────────────────────────────────────────────────────────

/// A request as resolved, before its address is judged.
struct Request<'f> {
    kind: String,
    method: String,
    url: &'f Val,
    /// The address that the receiver puts before it.
    base: Option<&'f Val>,
    query: Vec<String>,
    body: Sent,
}

/// What a request sends.
#[derive(Default)]
struct Sent {
    body: Option<Body>,
    unread: bool,
    /// The method parameter that is sent: its callers name the fields.
    param: Option<Param>,
}

/// How the addresses of calls use a name, a field or a member.
#[derive(Default)]
struct Uses {
    reads: u32,
    writes: u32,
    /// A call that is not a GET writes to the value itself, not only to an address that starts
    /// with it.
    written_bare: bool,
    /// A GET reads the value itself.
    read_bare: bool,
}

impl Uses {
    fn add(&mut self, write: bool, bare: bool) {
        if write {
            self.writes += 1;
            self.written_bare |= bare;
        } else {
            self.reads += 1;
            self.read_bare |= bare;
        }
    }

    /// Is the value, which the script reads `total` times, never read as an address? All its reads
    /// are then for the addresses of calls, one writes to the value itself and none of the GETs is
    /// of the value itself.
    fn only_written(&self, total: u32) -> bool {
        total == self.writes + self.reads && self.written_bare && !self.read_bare
    }
}

struct Resolver<'f> {
    facts: &'f Facts,
    /// The last unknown part of the address being read is named as a query.
    query_last: bool,
    /// The host of the address being read is unknown, and only assumed to be the page's.
    assumed: bool,
    /// The origin of the page.
    origin: &'f str,
    /// The calls learned of each [`kind_of`].
    kinds: [usize; 4],
    budget: usize,
    out: Learned,
    used: HashMap<(usize, &'f str), Uses>,
    used_fields: HashMap<(usize, &'f str), Uses>,
    used_members: HashMap<(usize, &'f str, &'f str), Uses>,
    used_deep: HashMap<(usize, &'f str, &'f str, &'f str), Uses>,
    /// The call sites of each method of each class.
    sites: HashMap<(usize, &'f str), Vec<&'f Site>>,
}

impl<'f> Resolver<'f> {
    fn new(facts: &'f Facts, budget: usize, origin: &'f str) -> Self {
        Self {
            facts,
            origin,
            query_last: false,
            assumed: false,
            kinds: [0; 4],
            budget,
            out: Learned::default(),
            used: HashMap::new(),
            used_fields: HashMap::new(),
            used_members: HashMap::new(),
            used_deep: HashMap::new(),
            sites: HashMap::new(),
        }
    }

    fn resolve_all(mut self) -> Learned {
        self.index_sites();
        let facts: &'f Facts = self.facts;
        for pending in &facts.calls {
            if self.budget == 0 {
                self.out.cut = true;
                break;
            }
            if let Some(request) = self.request(pending) {
                self.push(request);
            }
        }
        // the budget may have ended inside the last call
        self.out.cut |= self.budget == 0 && !facts.calls.is_empty();
        self.claim_constants();
        self.out
    }

    fn spend(&mut self, steps: usize) -> bool {
        self.budget = self.budget.saturating_sub(steps);
        self.budget > 0
    }

    /// [`Facts::declaring`], charged for every scope that it searches.
    fn declaring(&mut self, scope: usize, name: &str) -> Option<usize> {
        let (found, searched) = self.facts.declaring(scope, name);
        self.spend(searched * (1 + name.len() / 32));
        found
    }

    fn binding(&mut self, scope: usize, name: &str) -> Option<&'f Binding> {
        let facts: &'f Facts = self.facts;
        self.declaring(scope, name).and_then(|scope| facts.scopes[scope].names.get(name))
    }

    /// What a name, field or member stands for, when the script gives it one value. Other values
    /// are themselves.
    fn follow(&mut self, value: &'f Val) -> &'f Val {
        let mut value = self.follow_at(value, 0);
        for _ in 0..MAX_FOLLOW {
            let Val::Or(_, fallback) = value else { break };
            value = self.follow_at(fallback, 0);
        }
        value
    }

    /// [`Resolver::follow`] within `depth` members, each of which follows its own object: names
    /// may be members of each other (`a = a.b`), so the depth is bounded, not only the steps. A
    /// property that the script also writes elsewhere has no one value.
    fn follow_at(&mut self, mut value: &'f Val, depth: usize) -> &'f Val {
        let facts: &'f Facts = self.facts;
        for _ in 0..MAX_FOLLOW {
            if !self.spend(1) {
                break;
            }
            let next = match value {
                Val::Ref(name, scope) => {
                    self.binding(*scope, name).filter(|b| b.bound == 1).and_then(|b| b.value.as_ref())
                }
                Val::Field(class, name) => facts.classes[*class]
                    .fields
                    .get(name)
                    .filter(|f| f.assigned == 1 && !facts.absolute.contains(name))
                    .and_then(|f| f.value.as_ref()),
                Val::Member(object, name) if depth < MAX_FOLLOW && !facts.absolute.contains(name) => {
                    let changed = self.changed(object) && facts.written.contains(name);
                    match self.follow_at(object, depth + 1) {
                        Val::Obj(properties) if !changed => {
                            self.spend(properties.len());
                            property(properties, name)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            match next {
                Some(next) => value = next,
                None => break,
            }
        }
        value
    }

    /// May the unknown `value` at the start of an address be the page's own origin? Only when the
    /// script gives it no text anywhere. The match has no catch-all: a new kind of value does not
    /// build until it is decided here, and the answer for anything not listed is no.
    fn may_be_own_origin(&mut self, value: &'f Val, depth: usize) -> bool {
        if depth > MAX_FOLLOW || !self.spend(1) {
            return false;
        }
        let facts: &'f Facts = self.facts;
        match value {
            Val::Ref(name, scope) => match self.binding(*scope, name) {
                // a free name
                None => !facts.written.contains(name),
                // a direct function parameter
                Some(binding) if binding.parameter => binding.bound == 1 && !binding.texted,
                // another name for one of these
                Some(binding) => match &binding.value {
                    Some(value) if binding.bound == 1 => self.may_be_own_origin(value, depth + 1),
                    _ => false,
                },
            },
            Val::Member(object, property) => {
                // a path of the page is not its origin
                if self.is_location(object) {
                    return ORIGIN_PARTS.contains(&property.as_str());
                }
                let followed = self.follow_at(value, 0);
                if !std::ptr::eq(followed, value) {
                    return self.may_be_own_origin(followed, depth + 1);
                }
                !self.is_given(property) && !self.is_global(object, property) && self.is_outside(object, depth + 1)
            }
            Val::Field(_, name) => {
                let followed = self.follow_at(value, 0);
                // a call that is given one name is kept as an instance of it: see `is_unfilled`
                if !std::ptr::eq(followed, value) && !matches!(followed, Val::Instance(_)) {
                    return self.may_be_own_origin(followed, depth + 1);
                }
                !self.is_given(name) && self.is_unfilled(name, depth)
            }
            Val::Str(..)
            | Val::Obj(_)
            | Val::Scalar(_)
            | Val::Stringify(_)
            | Val::Params(_)
            | Val::FormData
            | Val::Function
            | Val::Own
            | Val::Concat(..)
            | Val::Holder(_)
            | Val::Instance(_)
            | Val::Axios(_)
            | Val::Or(..)
            | Val::Module
            | Val::Unknown => false,
        }
    }

    /// Does the script give a property of this name something?
    fn is_given(&self, name: &str) -> bool {
        self.facts.written.contains(name) || self.facts.keyed.contains(name)
    }

    /// Is `object.property` a name that the script declares, read through the global object?
    fn is_global(&self, object: &Val, property: &str) -> bool {
        matches!(object, Val::Ref(name, _) if ["window", "self", "globalThis"].contains(&name.as_str()))
            && self.facts.scopes[0].names.contains_key(property)
    }

    /// Is `value` a free name, an import, or a member of one, that the script does not write?
    fn is_outside(&mut self, value: &'f Val, depth: usize) -> bool {
        if depth > MAX_FOLLOW || !self.spend(1) {
            return false;
        }
        let facts: &'f Facts = self.facts;
        match value {
            Val::Module => true,
            Val::Ref(name, scope) => match self.binding(*scope, name) {
                None => !facts.written.contains(name),
                Some(binding) if binding.imported => !facts.written.contains(name),
                Some(binding) => match &binding.value {
                    Some(value) if binding.bound == 1 => self.is_outside(value, depth + 1),
                    _ => false,
                },
            },
            Val::Member(object, property) => {
                !self.is_given(property) && !self.is_global(object, property) && self.is_outside(object, depth + 1)
            }
            _ => false,
        }
    }

    /// Is `value` the `location` of the browser?
    fn is_location(&mut self, value: &'f Val) -> bool {
        match self.follow_at(value, 0) {
            Val::Ref(name, scope) => name == "location" && self.binding(*scope, name).is_none(),
            Val::Member(object, property) if property == "location" => matches!(object.as_ref(), Val::Ref(name, scope)
                if ["window", "document", "self", "globalThis", "top", "parent"].contains(&name.as_str())
                    && self.binding(*scope, name).is_none()),
            _ => false,
        }
    }

    /// Is the host that `value` stands for known without the script naming it: that of the page, or
    /// a literal?
    fn is_certain_host(&mut self, value: &'f Val) -> bool {
        match self.follow_at(value, 0) {
            Val::Str(..) => true,
            Val::Member(object, property) => ORIGIN_PARTS.contains(&property.as_str()) && self.is_location(object),
            _ => false,
        }
    }

    /// Is no field of this name, in any class, given a text?
    fn is_unfilled(&mut self, name: &str, depth: usize) -> bool {
        let facts: &'f Facts = self.facts;
        for class in &facts.classes {
            if !self.spend(1) || class.getters.contains(name) {
                return false;
            }
            let Some(field) = class.fields.get(name) else { continue };
            if field.texted {
                return false;
            }
            for (scope, passed) in &field.passed {
                let textless = match self.binding(*scope, passed) {
                    None => true,
                    Some(binding) if binding.parameter => !binding.texted,
                    Some(binding) => binding.imported || matches!(binding.value, Some(Val::Holder(_) | Val::Instance(_))),
                };
                if !textless || depth > MAX_FOLLOW {
                    return false;
                }
            }
        }
        true
    }

    /// May the literal that `value || literal` falls back to be taken: does the script give `value`
    /// no text that could be another host?
    fn is_silent(&mut self, value: &'f Val, depth: usize) -> bool {
        match value {
            Val::Str(text, _) => text.is_empty() || text.starts_with('/') && !text.starts_with("//"),
            Val::Member(object, property) => {
                let followed = self.follow_at(value, 0);
                if !std::ptr::eq(followed, value) {
                    return depth <= MAX_FOLLOW && self.is_silent(followed, depth + 1);
                }
                if self.is_location(object) {
                    return ORIGIN_PARTS.contains(&property.as_str());
                }
                !self.is_given(property) && self.is_unfollowed_root(object, depth + 1)
            }
            Val::Ref(name, scope) => match self.binding(*scope, name) {
                Some(binding) if !binding.parameter && binding.bound == 1 => {
                    depth <= MAX_FOLLOW && binding.value.as_ref().is_some_and(|v| self.is_silent(v, depth + 1))
                }
                _ => self.may_be_own_origin(value, depth + 1),
            },
            _ => self.may_be_own_origin(value, depth + 1),
        }
    }

    /// Is `value`, the object of a member, one that the script cannot be seen to fill?
    fn is_unfollowed_root(&mut self, value: &'f Val, depth: usize) -> bool {
        match value {
            Val::Member(object, property) => {
                depth <= MAX_FOLLOW && !self.is_given(property) && self.is_unfollowed_root(object, depth + 1)
            }
            Val::Ref(name, scope) => match self.binding(*scope, name) {
                Some(binding) if binding.parameter => binding.bound == 1,
                _ => self.is_outside(value, depth),
            },
            Val::Field(..) | Val::Own => true,
            _ => false,
        }
    }

    /// Is `value` a name whose object the script changes after it declares it?
    fn changed(&mut self, value: &Val) -> bool {
        matches!(value, Val::Ref(name, scope) if self.binding(*scope, name).is_some_and(|b| b.changed))
    }

    /// Is `value` a name, or a member of one, whose object gets fields after it is made?
    fn grown(&mut self, mut value: &Val) -> bool {
        while let Val::Member(object, _) = value {
            value = object;
        }
        matches!(value, Val::Ref(name, scope) if self.binding(*scope, name).is_some_and(|b| b.grown))
    }

    /// The one class that `value` holds or is an instance of.
    fn class_of(&mut self, value: &'f Val) -> Option<usize> {
        let held = match self.follow(value) {
            Val::Instance(of) => self.follow(of),
            held => held,
        };
        let Val::Holder((start, end)) = held else { return None };
        let classes = &self.facts.classes;
        let first = classes.partition_point(|c| c.start < *start);
        let inside = |index: usize| classes.get(index).is_some_and(|c| c.start < *end);
        (inside(first) && !inside(first + 1)).then_some(first)
    }

    /// Add the text of the address `value` to `out`; a part that is not known is a [`SLOT`] when it
    /// may be the page's own origin, and a [`DOUBT`] otherwise. A name, a field or a member is put
    /// in only when what it stands for is an address itself (a host, a base or a path): any other
    /// value of the script must not be saved or sent.
    fn text(&mut self, value: &'f Val, depth: usize, out: &mut String) {
        if out.len() > MAX_TEXT || depth > MAX_FOLLOW || !self.spend(1) {
            return self.unknown(out, false, None);
        }
        match value {
            Val::Str(text, _) => {
                self.spend(text.len() / 32);
                out.push_str(text);
            }
            Val::Concat(parts, _) => {
                for part in parts {
                    self.text(part, depth + 1, out);
                }
            }
            Val::Or(left, fallback) => {
                let absolute = matches!(fallback.as_ref(), Val::Str(text, _) if is_absolute(text));
                if absolute || self.is_silent(left, depth) {
                    if !absolute && at_host(out) && !self.is_certain_host(left) {
                        self.assumed = true;
                    }
                    self.text(fallback, depth + 1, out);
                } else {
                    self.unknown(out, false, None);
                }
            }
            Val::Ref(..) | Val::Field(..) | Val::Member(..) => match self.follow_at(value, 0) {
                stands @ (Val::Str(..) | Val::Concat(..) | Val::Or(..)) => {
                    let mut named = String::new();
                    let before = self.assumed;
                    self.text(stands, depth + 1, &mut named);
                    self.spend(named.len() / 32);
                    let address = named.is_empty()
                        || crate::ladder::looks_like_url(&named)
                        || named == "."
                        || named.strip_prefix(SLOT).is_some_and(|rest| rest.starts_with('/'));
                    // what stands further on in the address says nothing about its host
                    if !at_host(out) {
                        self.assumed = before;
                    }
                    if address {
                        out.push_str(&named);
                    } else {
                        let own = named.replace(SLOT, "").is_empty();
                        self.unknown(out, own, Some(value));
                    }
                }
                _ => {
                    let own = self.may_be_own_origin(value, 0);
                    if own && at_host(out) && !self.is_certain_host(value) {
                        self.assumed = true;
                    }
                    self.unknown(out, own, Some(value));
                }
            },
            Val::Obj(_)
            | Val::Scalar(_)
            | Val::Stringify(_)
            | Val::Params(_)
            | Val::FormData
            | Val::Function
            | Val::Own
            | Val::Holder(_)
            | Val::Instance(_)
            | Val::Axios(_)
            | Val::Module
            | Val::Unknown => self.unknown(out, false, None),
        }
    }

    /// Add the mark of an unknown part, and note whether its name says that it is a query.
    fn unknown(&mut self, out: &mut String, own: bool, value: Option<&Val>) {
        let name = match value {
            Some(Val::Ref(name, _) | Val::Field(_, name) | Val::Member(_, name)) => name.to_ascii_lowercase(),
            _ => String::new(),
        };
        let has = |words: &[&str]| words.iter().any(|word| name.contains(word));
        self.query_last = (name == "q" || name == "qs" || has(&["query", "param", "search", "suffix", "filter"]))
            && !has(&["url", "path", "uri", "endpoint", "route", "href"]);
        out.push_str(if own { SLOT } else { DOUBT });
    }

    /// The address of a request, or `None`: it is learned only when its host is certain (the
    /// page's, or a whole literal one) and its path names something (a segment that is literal and
    /// not only a base word). A false operation costs more than a missed one, so every doubt ends
    /// here.
    fn address(&mut self, url: &'f Val, base: Option<&'f Val>) -> Option<String> {
        let mut address = String::new();
        self.assumed = false;
        self.text(url, 0, &mut address);
        let query_last = self.query_last;
        if let Some(base) = base
            && !is_absolute(&address)
        {
            // what the client puts after its base may be an address of its own
            if address.starts_with(DOUBT) {
                return None;
            }
            // the host is that of the base
            let mut prefix = String::new();
            self.assumed = false;
            self.text(base, 0, &mut prefix);
            address = format!("{}/{}", prefix.trim_end_matches('/'), address.trim_start_matches('/'));
        }
        // the parts at the start that may be the page's own origin
        let mut rest = address.as_str();
        while let Some(after) = rest.strip_prefix(SLOT) {
            if !after.starts_with('/') && !after.starts_with(SLOT) {
                return None;
            }
            rest = after;
        }
        // the host: `literal` is the scheme and host that the script writes out
        let mut literal = "";
        if let Some(after) = ["http://", "https://", "//"].iter().find_map(|scheme| rest.strip_prefix(scheme)) {
            let (authority, path) = after.split_at(after.find(['/', '?', '#']).unwrap_or(after.len()));
            if authority.contains(SLOT) || authority.contains(DOUBT) {
                if !unknown_host(authority) {
                    return None;
                }
            } else {
                literal = &rest[..rest.len() - path.len()];
            }
            rest = path;
        } else if rest.starts_with(DOUBT) || rest.strip_prefix('/').is_some_and(|after| after.starts_with(DOUBT)) {
            return None;
        }
        // the path, without its query
        let (path, query) = rest.split_at(rest.find(['?', '#']).unwrap_or(rest.len()));
        if path.contains('\\') {
            return None;
        }
        let path = path.replace(DOUBT, SLOT);
        let mut path = path.as_str();
        // an unknown part that is joined to a word may be a longer path: only a query is left off
        if let Some(head) = path.strip_suffix(SLOT)
            && !head.ends_with('/')
            && query_last
            && query.is_empty()
        {
            path = head;
        }
        if path.match_indices(SLOT).any(|(at, _)| !path[..at].ends_with('/')) {
            return None;
        }
        if !path.split('/').any(|segment| !segment.is_empty() && !id_like(segment) && !is_base_word(segment)) {
            return None;
        }
        // a host that the script writes out is not assumed
        self.assumed &= literal.is_empty();
        let address = format!("{literal}{path}{}", query.replace(DOUBT, SLOT));
        (address.len() <= MAX_TEXT && crate::ladder::looks_like_url(&address)).then_some(address)
    }

    fn push(&mut self, request: Request<'f>) {
        let Request { kind, method, url, base, query, mut body } = request;
        let Some(address) = self.address(url, base) else { return };
        let host_assumed = self.assumed;
        // an address that the budget cut short says less than the script does
        if self.budget == 0 {
            self.out.cut = true;
            return;
        }
        let kind_index = kind_of(&method, is_foreign(&address, self.origin));
        if self.kinds[kind_index] == MAX_SCRIPT_CALLS {
            self.out.cut = true;
            return;
        }
        self.kinds[kind_index] += 1;
        if let Some(param) = body.param.take() {
            self.name_from_callers(param, &mut body);
        }
        self.claim(url, 0, method != "GET", false);
        let call = ObservedCall { method, url: address, query, body: body.body, body_unread: body.unread, host_assumed };
        self.out.calls.push(ScriptCall { kind, call });
    }

    // ── Bodies ───────────────────────────────────────────────────────────────

    /// The shape of a value, of at most `nodes` fields and [`MAX_DEPTH`] levels; `unread` is set
    /// when some of it could not be read.
    fn shape(&mut self, value: &'f Val, depth: usize, nodes: &mut usize, unread: &mut bool) -> Shape {
        *unread |= self.changed(value) || self.grown(value) || self.may_grow(value);
        self.spend(1);
        match self.follow(value) {
            Val::Str(text, _) if text.len() <= MAX_TYPED => Shape::of(string_type(text)),
            Val::Str(..) | Val::Stringify(_) | Val::Concat(..) => Shape::of(FieldType::String),
            Val::Scalar(ty) => Shape::of(*ty),
            Val::Obj(properties) => {
                let mut out = Shape::of(FieldType::Object);
                for (name, value) in properties {
                    match name {
                        _ if depth >= MAX_DEPTH => break,
                        None => *unread = true,
                        Some(name) if !is_field_name(name) => out.map = true,
                        Some(name) => match nodes.checked_sub(1) {
                            Some(left) if self.spend(1) => {
                                *nodes = left;
                                let field = self.shape(value, depth + 1, nodes, unread);
                                out.fields.insert(name.clone(), field);
                            }
                            _ => *unread = true,
                        },
                    }
                }
                out
            }
            _ => Shape::of(FieldType::Unknown),
        }
    }

    /// Can the object that `value` stands for get fields after it is made? A field can, and so can
    /// a name whose object starts empty.
    fn may_grow(&mut self, value: &'f Val) -> bool {
        match value {
            Val::Field(..) => true,
            Val::Ref(..) | Val::Member(..) => matches!(self.follow(value), Val::Obj(p) if p.is_empty()),
            _ => false,
        }
    }

    /// The parameter of a method that `value` is, if it is one.
    fn param(&mut self, value: &Val) -> Option<Param> {
        let Val::Ref(name, scope) = value else { return None };
        self.binding(*scope, name).filter(|b| b.bound == 1).and_then(|b| b.param)
    }

    /// The body of the encoding `media` whose fields are those of `value`.
    fn encoded(&mut self, media: Media, value: &'f Val) -> Sent {
        let param = self.param(value);
        let mut unread = false;
        let mut nodes = MAX_NODES - 1;
        let mut shape = self.shape(value, 0, &mut nodes, &mut unread);
        if !matches!(self.follow(value), Val::Obj(_)) {
            // the encoding is known, the fields are not
            unread = true;
            shape = Shape::of(FieldType::Object);
        }
        Sent { body: Some(Body { media, shape }), unread, param }
    }

    /// The body that `value` is. A client sends an object in its own encoding `object`; `fetch`
    /// has none, and sends only what is encoded before.
    fn body(&mut self, value: &'f Val, object: Option<Media>) -> Sent {
        // only what the call itself holds says that there is no body
        match value {
            Val::Scalar(FieldType::Null) => return Sent::default(),
            Val::Obj(properties) if properties.is_empty() => return Sent::default(),
            _ => {}
        }
        match self.follow(value) {
            Val::Stringify(inner) => self.encoded(Media::Json, inner),
            Val::Params(inner) => self.encoded(Media::Form, inner),
            Val::FormData => {
                let shape = Shape::of(FieldType::Object);
                Sent { body: Some(Body { media: Media::Multipart, shape }), unread: true, param: None }
            }
            Val::Function => Sent::default(),
            _ => match object {
                Some(media) => self.encoded(media, value),
                None => Sent { body: None, unread: true, param: None },
            },
        }
    }

    fn index_sites(&mut self) {
        let facts: &'f Facts = self.facts;
        for site in &facts.sites {
            if !self.spend(1) {
                break;
            }
            let held = match &site.receiver {
                Receiver::Field(field) => site
                    .class
                    .and_then(|class| facts.classes[class].fields.get(field))
                    .and_then(|f| f.value.as_ref()),
                Receiver::Name(scope, name) => self.binding(*scope, name).and_then(|b| b.value.as_ref()),
                _ => None,
            };
            let named = match &site.receiver {
                Receiver::This => site.class,
                _ => held.and_then(|value| self.class_of(value)),
            };
            // without a known class: the one class that has such a method, for a receiver whose
            // origin is not known
            let class = named.or_else(|| {
                let unknown = match &site.receiver {
                    Receiver::This | Receiver::Other => false,
                    _ => held.is_none_or(|value| {
                        matches!(self.follow(value), Val::Ref(..) | Val::Field(..) | Val::Member(..) | Val::Module | Val::Unknown | Val::Own)
                    }),
                };
                match facts.methods.get(&site.method).map(Vec::as_slice) {
                    Some([only]) if unknown => Some(*only),
                    _ => None,
                }
            });
            let Some(class) = class.filter(|c| facts.classes[*c].methods.contains(&site.method)) else { continue };
            let sites = self.sites.entry((class, site.method.as_str())).or_default();
            if sites.len() < MAX_SITES {
                sites.push(site);
            }
        }
    }

    /// Add to the body the names of the object literals that the callers of the method pass.
    fn name_from_callers(&mut self, (declared, position): Param, sent: &mut Sent) {
        let facts: &'f Facts = self.facts;
        let (class, method) = &facts.declared[declared];
        let Some(body) = &mut sent.body else { return };
        // a caller may pass other things too
        sent.unread = true;
        let Some(sites) = self.sites.get(&(*class, method.as_str())).cloned() else { return };
        for site in sites {
            let Some(Some(value)) = site.args.get(position) else { continue };
            let shape = self.shape(value, 0, &mut { MAX_NODES - 1 }, &mut false);
            body.shape.map |= shape.map;
            for (name, field) in shape.fields {
                if body.shape.fields.len() < MAX_NODES - 1 || body.shape.fields.contains_key(&name) {
                    let known = body.shape.fields.entry(name).or_insert_with(|| Shape { seen: 1, ..Shape::default() });
                    known.types.extend(field.types);
                }
            }
        }
    }

    // ── Requests ─────────────────────────────────────────────────────────────

    /// The properties of the options of a call; `None` when they cannot be read.
    fn options(&mut self, value: Option<&'f Val>) -> Option<&'f [(Option<String>, Val)]> {
        let Some(value) = value else { return Some(&[]) };
        if self.changed(value) {
            return None;
        }
        match self.follow(value) {
            Val::Obj(properties) => Some(properties),
            _ => None,
        }
    }

    /// The method that `value` names.
    fn named_method(&mut self, value: &'f Val) -> Option<String> {
        match self.follow(value) {
            Val::Str(method, _) => http_method(method),
            _ => None,
        }
    }

    /// The method the options name; `absent` when they name none, `None` when it cannot be read.
    fn method(&mut self, options: &'f [(Option<String>, Val)], name: &str, absent: &str) -> Option<String> {
        match property(options, name) {
            Some(value) => self.named_method(value),
            None if options.iter().any(|(name, _)| name.is_none()) => None,
            None => Some(absent.to_string()),
        }
    }

    /// The names of the query that the object `value` gives.
    fn query(&mut self, value: Option<&'f Val>) -> Vec<String> {
        match value.map(|v| self.follow(v)) {
            Some(Val::Obj(properties)) => {
                self.spend(properties.len());
                properties.iter().filter_map(|(name, _)| name.as_ref().filter(|n| is_field_name(n)).cloned()).collect()
            }
            _ => Vec::new(),
        }
    }

    /// The address that an instance of axios puts before those of its calls.
    fn base(&mut self, receiver: &'f Val) -> Option<&'f Val> {
        let facts: &'f Facts = self.facts;
        if let Val::Axios(base) = self.follow(receiver) {
            if facts.stray_base {
                return Some(&UNREAD);
            }
            return (!matches!(base.as_ref(), Val::Str(text, _) if text.is_empty())).then_some(base);
        }
        match receiver {
            Val::Ref(name, scope) => {
                let declared = self.declaring(*scope, name);
                let binding = declared.and_then(|scope| facts.scopes[scope].names.get(name));
                // one of several clients, some with a base address
                if binding.is_some_and(|b| b.based && b.bound > 1) {
                    return Some(&UNREAD);
                }
                let default = facts.bases.get(&(declared.unwrap_or(0), name.clone()));
                let axios = name == "axios" && binding.is_none_or(|b| b.imported);
                default.or_else(|| (axios && facts.stray_base).then_some(&UNREAD))
            }
            Val::Field(class, name) => {
                let field = facts.classes[*class].fields.get(name);
                field.is_some_and(|f| f.based && f.assigned > 1).then_some(&UNREAD)
            }
            // a client that cannot be told apart from those that have a base address
            Val::Unknown | Val::Module => facts.has_base.then_some(&UNREAD),
            _ => None,
        }
    }

    fn request(&mut self, pending: &'f Pending) -> Option<Request<'f>> {
        if !self.spend(1) {
            return None;
        }
        match pending {
            Pending::Fetch { url, options } => {
                let options = self.options(options.as_ref())?;
                let method = self.method(options, "method", "GET")?;
                let body = match property(options, "body") {
                    Some(value) if method != "GET" && method != "HEAD" => self.body(value, None),
                    _ => Sent::default(),
                };
                Some(Request { kind: "fetch".to_string(), method, url, base: None, query: Vec::new(), body })
            }
            Pending::Verb { method, url, data, config, receiver, object } => {
                let base = self.base(receiver);
                // a base address that the call sets itself is not followed
                let settings = if matches!(*method, "GET" | "HEAD" | "DELETE") { data } else { config };
                if let Some(settings) = settings
                    && let Val::Obj(properties) = self.follow(settings)
                    && property(properties, "baseURL").is_some()
                {
                    return None;
                }
                let mut query = Vec::new();
                let mut body = Sent::default();
                match data.as_ref() {
                    // the second argument of a read is its configuration
                    Some(config) if matches!(*method, "GET" | "HEAD") => {
                        if let Val::Obj(properties) = self.follow(config) {
                            query = self.query(property(properties, "params"));
                        }
                    }
                    Some(data) if *method != "DELETE" => body = self.body(data, Some(*object)),
                    _ => {}
                }
                let kind = format!("axios.{}", method.to_ascii_lowercase());
                Some(Request { kind, method: method.to_string(), url, base, query, body })
            }
            Pending::Config { kind, first, second, receiver, object } => {
                let base = self.base(receiver);
                // `axios(url, config)` or `axios(config)`
                let address = match first {
                    Some(value) if matches!(self.follow(value), Val::Str(..) | Val::Concat(..)) => first.as_ref(),
                    _ => None,
                };
                let config = if address.is_some() || first.is_none() { second } else { first };
                let options = self.options(config.as_ref())?;
                // a base address that the call sets itself is not followed
                if property(options, "baseURL").is_some() {
                    return None;
                }
                let url = address.or_else(|| property(options, "url"))?;
                // a wrapper may call the method `type`; so may anything, so there only a method counts
                let by_type = property(options, "method").is_none()
                    && property(options, "type").is_some_and(|value| *object == Media::Form || *kind == "request" && self.named_method(value).is_some());
                if *kind == "request" && !by_type && property(options, "type").is_some() && property(options, "method").is_none() {
                    return None;
                }
                let method = self.method(options, if by_type { "type" } else { "method" }, "GET")?;
                let data = property(options, "data");
                let reads = method == "GET" || method == "HEAD";
                let mut query = self.query(property(options, "params"));
                if reads {
                    query.extend(self.query(data));
                }
                let body = match data {
                    Some(data) if !reads => self.body(data, Some(*object)),
                    _ => Sent::default(),
                };
                Some(Request { kind: kind.to_string(), method, url, base, query, body })
            }
            Pending::Open { method, url, sent_by } => {
                let method = self.named_method(method)?;
                let facts: &'f Facts = self.facts;
                let value = sent_by.as_ref().and_then(|key| facts.sent.get(key));
                let body = match value {
                    Some(value) if method != "GET" && method != "HEAD" => self.body(value, Some(Media::Json)),
                    _ => Sent::default(),
                };
                Some(Request { kind: "xhr.open".to_string(), method, url, base: None, query: Vec::new(), body })
            }
        }
    }

    // ── Claims ───────────────────────────────────────────────────────────────

    /// Count how the names, fields and members in the address of a call are used, and claim the
    /// literals of one that is not a GET. `prefix`: `value` is only the start of the address, which
    /// something may read on its own.
    fn claim(&mut self, value: &'f Val, depth: usize, write: bool, prefix: bool) {
        if depth > MAX_FOLLOW || !self.spend(1) {
            return;
        }
        match value {
            Val::Or(_, fallback) => self.claim(fallback, depth + 1, write, prefix),
            Val::Str(_, span) if write && !prefix => {
                self.out.claimed.insert(*span);
            }
            Val::Concat(parts, template) => {
                if write && !prefix {
                    self.out.claimed.extend(*template);
                }
                for (part, is_prefix) in parts.iter().zip(prefixes(parts)) {
                    // the text of a template is claimed with the template
                    if template.is_none() || !matches!(part, Val::Str(..)) {
                        self.claim(part, depth + 1, write, prefix || is_prefix);
                    }
                }
            }
            Val::Ref(name, scope) => {
                if let Some(scope) = self.declaring(*scope, name) {
                    self.used.entry((scope, name.as_str())).or_default().add(write, !prefix);
                }
            }
            Val::Field(class, name) => self.used_fields.entry((*class, name.as_str())).or_default().add(write, !prefix),
            Val::Member(object, property) => match object.as_ref() {
                Val::Ref(name, scope) => {
                    if let Some(scope) = self.declaring(*scope, name) {
                        self.used_members.entry((scope, name.as_str(), property.as_str())).or_default().add(write, !prefix);
                    }
                }
                Val::Member(outer, first) => {
                    if let Val::Ref(name, scope) = outer.as_ref()
                        && let Some(scope) = self.declaring(*scope, name)
                    {
                        let key = (scope, name.as_str(), first.as_str(), property.as_str());
                        self.used_deep.entry(key).or_default().add(write, !prefix);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    /// The literals of a constant, a field or a property of a constant object that only such calls
    /// read are claimed with them.
    fn claim_constants(&mut self) {
        let facts: &'f Facts = self.facts;
        let names: HashSet<&str> = self
            .used
            .keys()
            .map(|(_, name)| *name)
            .chain(self.used_members.keys().map(|(_, name, _)| *name))
            .chain(self.used_deep.keys().map(|(_, name, ..)| *name))
            .collect();
        let mut reads: HashMap<(usize, &str), u32> = HashMap::new();
        for (scope, name) in &facts.reads {
            if self.budget == 0 {
                return;
            }
            if names.contains(name.as_str())
                && let Some(scope) = self.declaring(*scope, name)
            {
                *reads.entry((scope, name.as_str())).or_default() += 1;
            }
        }
        // of the reads of a name, those that take a property of it
        let mut through: HashMap<(usize, &str), u32> = HashMap::new();
        let mut properties: HashMap<(usize, &str, &str), u32> = HashMap::new();
        for (scope, name, property) in &facts.members {
            if self.budget == 0 {
                return;
            }
            if names.contains(name.as_str())
                && let Some(scope) = self.declaring(*scope, name)
            {
                *through.entry((scope, name.as_str())).or_default() += 1;
                *properties.entry((scope, name.as_str(), property.as_str())).or_default() += 1;
            }
        }
        let mut deeper: HashMap<(usize, &str, &str), u32> = HashMap::new();
        let mut leaves: HashMap<(usize, &str, &str, &str), u32> = HashMap::new();
        for (scope, name, first, property) in &facts.deep {
            if self.budget == 0 {
                return;
            }
            if names.contains(name.as_str())
                && let Some(scope) = self.declaring(*scope, name)
            {
                *deeper.entry((scope, name.as_str(), first.as_str())).or_default() += 1;
                *leaves.entry((scope, name.as_str(), first.as_str(), property.as_str())).or_default() += 1;
            }
        }
        // counts that the budget cut short would say too little is read
        if self.budget == 0 {
            return;
        }
        // one declaration with a value, that no other script can import
        let constant = |scope: usize, name: &str| {
            facts.scopes[scope].names.get(name).filter(|b| b.bound == 1 && !b.exported)
        };
        let mut claimed = Vec::new();
        for ((scope, name), used) in std::mem::take(&mut self.used) {
            if reads.get(&(scope, name)).is_some_and(|total| used.only_written(*total)) {
                claimed.extend(constant(scope, name).and_then(|b| b.value.as_ref()));
            }
        }
        // a subclass reads the fields of its superclass
        let derived_open = facts.classes.iter().any(|class| class.derived && class.open);
        for ((class, name), used) in std::mem::take(&mut self.used_fields) {
            if !derived_open
                && !facts.classes[class].open
                && let Some(field) = facts.classes[class].fields.get(name)
                && field.assigned == 1
                && !facts.foreign.contains_key(name)
                && used.only_written(field.reads)
            {
                claimed.extend(field.value.as_ref());
            }
        }
        for ((scope, name, wanted), used) in std::mem::take(&mut self.used_members) {
            // the object is only ever used through its properties, and none of them is changed
            if reads.get(&(scope, name)) == through.get(&(scope, name))
                && properties.get(&(scope, name, wanted)).is_some_and(|total| used.only_written(*total))
                && let Some(Val::Obj(object)) = constant(scope, name).filter(|b| !b.changed).and_then(|b| b.value.as_ref())
            {
                claimed.extend(property(object, wanted));
            }
        }
        for ((scope, name, first, wanted), used) in std::mem::take(&mut self.used_deep) {
            // both objects are only ever used through their properties
            if reads.get(&(scope, name)) == through.get(&(scope, name))
                && properties.get(&(scope, name, first)) == deeper.get(&(scope, name, first))
                && leaves.get(&(scope, name, first, wanted)).is_some_and(|total| used.only_written(*total))
                && let Some(Val::Obj(object)) =
                    constant(scope, name).filter(|b| !b.changed && !b.grown).and_then(|b| b.value.as_ref())
                && let Some(Val::Obj(inner)) = property(object, first)
            {
                claimed.extend(property(inner, wanted));
            }
        }
        for value in claimed {
            literals(value, &mut self.out.claimed);
        }
    }
}

/// For each part of a sum: is it only the start of the address? It is when nothing stands before it
/// and something follows.
fn prefixes(parts: &[Val]) -> impl Iterator<Item = bool> + '_ {
    let empty = |part: &Val| matches!(part, Val::Str(text, _) if text.is_empty());
    let first = parts.iter().position(|part| !empty(part));
    let last = parts.iter().rposition(|part| !empty(part));
    (0..parts.len()).map(move |i| Some(i) == first && first != last)
}

/// The spans of the literals written in `value` that are not only the start of it.
fn literals(value: &Val, out: &mut HashSet<Span>) {
    match value {
        Val::Str(_, span) => {
            out.insert(*span);
        }
        Val::Or(_, fallback) => literals(fallback, out),
        Val::Concat(parts, template) => {
            out.extend(*template);
            for (part, is_prefix) in parts.iter().zip(prefixes(parts)) {
                if !is_prefix && (template.is_none() || !matches!(part, Val::Str(..))) {
                    literals(part, out);
                }
            }
        }
        _ => {}
    }
}

/// Is the authority of an address wholly unknown: slots, with a port of digits or none?
fn unknown_host(authority: &str) -> bool {
    let mut rest = authority;
    while let Some(after) = rest.strip_prefix(SLOT) {
        rest = after;
    }
    rest.is_empty() || rest.strip_prefix(':').is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// A word that paths have before their resources, so that it names none by itself.
fn is_base_word(word: &str) -> bool {
    let version = word.strip_prefix('v').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    version || ["api", "rest", "services"].contains(&word)
}

/// Is `expr` the member `object.property`?
fn is_member(expr: &Expression, object: &str, property: &str) -> bool {
    matches!(expr, Expression::StaticMemberExpression(m)
        if m.property.name == property && matches!(&m.object, Expression::Identifier(o) if o.name == object))
}

fn argument<'a, 'b>(call: &'b CallExpression<'a>, index: usize) -> Option<&'b Expression<'a>> {
    call.arguments.get(index).and_then(Argument::as_expression)
}

/// The method a call names, if it is one of HTTP.
fn http_method(text: &str) -> Option<String> {
    let method = text.to_ascii_uppercase();
    ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].contains(&method.as_str()).then_some(method)
}

/// The last property of that name.
fn property<'v>(properties: &'v [(Option<String>, Val)], name: &str) -> Option<&'v Val> {
    properties.iter().rev().find(|(n, _)| n.as_deref() == Some(name)).map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    /// The calls of `script`, on a page at `http://h.test`.
    fn called(script: &str) -> Vec<String> {
        let parsed = super::super::parse_script(script, Some("http://h.test"));
        let mut out: Vec<String> = parsed.calls.iter().map(|c| format!("{} {}", c.call.method, c.call.url)).collect();
        out.sort();
        out.dedup();
        out
    }

    fn check(rows: &[(&str, &[&str])]) {
        let wrong: Vec<String> = rows
            .iter()
            .filter(|(script, expected)| called(script) != *expected)
            .map(|(script, expected)| format!("{script}\n    expected {expected:?}\n    learned  {:?}", called(script)))
            .collect();
        assert!(wrong.is_empty(), "{} of {} rows:\n{}", wrong.len(), rows.len(), wrong.join("\n"));
    }

    /// Scripts that write a foreign host, or an address that is not certain: no call.
    pub(super) const FOREIGN: &[&str] = &[
        // review 1
        "const DOMAIN = 'partner.example'; fetch('https://' + DOMAIN + '/o', {method: 'POST'})",
        // review 2
        "function f(region) { fetch(`https://${region}.partner.example/o`, {method: 'POST'}) }",
        "const cfg = {domain: 'partner.example'}; fetch('https://' + cfg.domain + '/o', {method: 'POST'})",
        "class A { domain = 'partner.example'; go() { fetch('https://' + this.domain + '/o', {method: 'POST'}) } }",
        "function f(region) { const h = `${region}.partner.example`; fetch(`https://${h}/o`, {method: 'POST'}) }",
        // review 3, 3-1
        "const API = prod ? 'https://api.partner.example' : 'https://sandbox.partner.example'; axios.post(API + '/o', {a: 1})",
        "fetch(`https://${prod ? 'a.partner.example' : 'b.partner.example'}/o`, {method: 'POST'})",
        "const HOSTS = {a: 'https://a.partner.example'}; axios.post(HOSTS[env] + '/o', {a: 1})",
        "let h = 'https://a.partner.example'; h = other; axios.post(h + '/o', {a: 1})",
        "axios.create({baseURL: prod ? 'https://a.partner.example' : 'https://b.partner.example'}).post('/o', {a: 1})",
        "axios.defaults.baseURL = prod ? 'https://a.partner.example' : ''; axios.post('/o', {a: 1})",
        // other ways in
        "const X = 'https://partner.example'; fetch((X || '') + '/o', {method: 'POST'})",
        "const h = pick(); fetch(h + '/o', {method: 'POST'})",
        "fetch(pick('https://partner.example') + '/o', {method: 'POST'})",
        "fetch((a || b) + '/o', {method: 'POST'})",
        "fetch(hosts[0] + '/o', {method: 'POST'})",
        "window.API = 'https://partner.example'; fetch(window.API + '/o', {method: 'POST'})",
        "window.API = 'https://partner.example'; fetch(API + '/o', {method: 'POST'})",
        "const w = window; w.API = 'https://partner.example'; fetch(window.API + '/o', {method: 'POST'})",
        "Object.assign(env, {api: 'https://partner.example'}); fetch(env.api + '/o', {method: 'POST'})",
        "Object.defineProperty(window, 'API', {value: x}); fetch(API + '/o', {method: 'POST'})",
        "function f(h = 'https://partner.example') { fetch(h + '/o', {method: 'POST'}) }",
        "!function(h) { fetch(h + '/o', {method: 'POST'}) }('https://partner.example')",
        "function f(h) { fetch('https://' + h + '/o', {method: 'POST'}) } f('partner.example')",
        "const P = 'https://partner.example'; function f(h) { fetch(h + '/o', {method: 'POST'}) } f(P)",
        "['https://a.partner.example'].forEach(h => fetch(h + '/o', {method: 'POST'}))",
        "class A { get base() { return 'https://partner.example' } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class B { base = 'https://partner.example' } class A extends B { go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class A { go() { fetch(this.base + '/o', {method: 'POST'}) } } const a = new A(); a.base = 'https://partner.example'",
        "class A { constructor() { this.base = pick('https://partner.example') } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "const cfg = {url: '/a'}; cfg.url = other; fetch(cfg.url + '/o', {method: 'POST'})",
        "import API from './env'; fetch(API + '/o', {method: 'POST'})",
        "function f(opts) { fetch(opts.host + '/o', {method: 'POST'}) }",
        "fetch('/' + (prod ? '/partner.example' : '') + '/o', {method: 'POST'})",
        "axios.create({baseURL: '/api'}).post((prod ? 'https://partner.example' : '') + '/o', {a: 1})",
        "axios.create({baseURL: '/api'}).post('HTTPS://partner.example/o', {a: 1})",
        "fetch('/\\\\partner.example/o', {method: 'POST'})",
        "axios.create(prod ? {baseURL: 'https://partner.example'} : {}).post('/o', {a: 1})",
        "const c = {baseURL: 'https://partner.example'}; axios.create({...c}).post('/o', {a: 1})",
        "function f(opts) { axios.create(opts).post('/o', {a: 1}) }",
        "axios.post('/o', {a: 1}, {baseURL: 'https://partner.example'})",
        "const d = axios.defaults; d.baseURL = 'https://partner.example'; axios.post('/o', {a: 1})",
        "let c = axios.create({baseURL: 'https://a.partner.example'}); c = axios.create({baseURL: 'https://b.partner.example'}); c.post('/o', {a: 1})",
        "const all = {a: axios.create({baseURL: 'https://a.partner.example'})}; all[region].post('/o', {a: 1})",
        // found by trying to get past the rule
        "const o = {send(h) { fetch(h + '/o', {method: 'POST'}) }}; o.send('https://partner.example')",
        "const o = {}; o.send = function (h) { fetch(h + '/o', {method: 'POST'}) }; o.send('https://partner.example')",
        "class A { send = h => fetch(h + '/o', {method: 'POST'}); go() { this.send('https://partner.example') } }",
        "function send(h) { fetch(h + '/o', {method: 'POST'}) } ['https://partner.example'].forEach(send)",
        "API = 'https://partner.example'; fetch(window.API + '/o', {method: 'POST'})",
        "class A { go() { fetch(this.base + '/o', {method: 'POST'}) } } new A({base: 'https://partner.example'})",
        "boot({api: 'https://partner.example'}); fetch(env.api + '/o', {method: 'POST'})",
        "const c = axios.create(); c.interceptors.request.use(r => { r.baseURL = pick; return r }); c.post('/o', {a: 1})",
        "const s = {http: axios.create()}; s.http.defaults.baseURL = 'https://partner.example'; s.http.post('/o', {a: 1})",
        "axios.defaults = {baseURL: 'https://partner.example'}; axios.post('/o', {a: 1})",
        // review 4
        "class A { constructor() { this['base'] = 'https://partner.example' } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class A { constructor() { [this.base] = ['https://partner.example'] } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class A { constructor() { ({url: this.base} = CONFIG) } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class A { get #base() { return 'https://partner.example' } go() { fetch(this.#base + '/o', {method: 'POST'}) } }",
        "class A { constructor() { this.base += pick(x) } go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "const defaults = {api: 'https://partner.example'}; class A { constructor() { this.cfg = {...defaults} } go() { axios.post((this.cfg.api || '') + '/o', {a: 1}) } }",
        "boot({api: 'https://partner.example'}); fetch((env.api || '') + '/o', {method: 'POST'})",
        "function getBase() { return 'https://partner.example' } class A { base = getBase(); go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "class A { base = pick(x, y); go() { fetch(this.base + '/o', {method: 'POST'}) } }",
        "fetch(location.pathname + '/o', {method: 'POST'})",
        "fetch(location.href + '/o', {method: 'POST'})",
        "fetch(window.location.pathname + '/o', {method: 'POST'})",
        "const l = window.location; fetch(l.pathname + '/o', {method: 'POST'})",
        "const {pathname} = location; fetch(pathname + '/o', {method: 'POST'})",
        "Object.assign(env, {api: prod ? 'https://a.partner.example' : 'https://b.partner.example'}); fetch(env.api + '/o', {method: 'POST'})",
        "boot({api: '' + 'https://partner.example'}); fetch(env.api + '/o', {method: 'POST'})",
        "const {apiUrl = 'https://partner.example'} = window.config; fetch(apiUrl + '/o', {method: 'POST'})",
        "function f(opts) { const {host} = opts; fetch(host + '/o', {method: 'POST'}) }",
        "var x = n(5); fetch(x + '/o', {method: 'POST'})",
        "var e = pick('https://partner.example'); fetch(e.url + '/o', {method: 'POST'})",
        "fetch(import.meta.url + '/o', {method: 'POST'})",
    ];

    #[test]
    fn a_host_that_is_not_certain_gives_no_call() {
        let rows: Vec<(&str, &[&str])> = FOREIGN.iter().map(|script| (*script, &[] as &[&str])).collect();
        check(&rows);
    }

    #[test]
    fn a_host_that_is_certain_is_learned() {
        let own: &[&str] = &["POST /o"];
        check(&[
            ("fetch(host + '/o', {method: 'POST'})", own),
            ("fetch(env.apiUrl + '/o', {method: 'POST'})", own),
            ("fetch(window.env.apiUrl + '/o', {method: 'POST'})", own),
            ("import {env} from './e'; fetch(`${env.apiUrl}/o`, {method: 'POST'})", own),
            ("function f(host) { fetch(`https://${host}/o`, {method: 'POST'}) }", own),
            ("function f(base) { fetch(base + '/o', {method: 'POST'}) }", own),
            ("class A { go() { fetch(this.base + '/o', {method: 'POST'}) } }", own),
            ("class A { base = inject(Config); go() { fetch(this.base + '/o', {method: 'POST'}) } }", own),
            ("fetch(location.origin + '/o', {method: 'POST'})", own),
            ("fetch(window.location.origin + '/o', {method: 'POST'})", own),
            ("fetch(`${document.location.origin}/o`, {method: 'POST'})", own),
            ("window.location = x; fetch(location.origin + '/o', {method: 'POST'})", own),
            ("fetch(location.protocol + '//' + location.host + '/o', {method: 'POST'})", own),
            ("const P = ''; fetch(P + '/o', {method: 'POST'})", own),
            ("function f(cfg) { fetch((cfg.api || '') + '/o', {method: 'POST'}) }", own),
            ("function f(cfg) { fetch((cfg.api || '/api') + '/o', {method: 'POST'}) }", &["POST /api/o"]),
            ("const base = window.API_BASE; fetch(base + '/o', {method: 'POST'})", own),
            ("axios.create({baseURL: '/api'}).post('/o', {a: 1})", &["POST /api/o"]),
            ("axios.create({timeout: 5}).post('/o', {a: 1})", own),
            ("axios.defaults.baseURL = '/api'; axios.post('/o', {a: 1})", &["POST /api/o"]),
            ("fetch('http://h.test/o', {method: 'POST'})", &["POST http://h.test/o"]),
            // written out in full: kept as written, and left to the scope of the crawl
            ("fetch('https://partner.example/o', {method: 'POST'})", &["POST https://partner.example/o"]),
            ("const P = ''; fetch('https://partner.example' + P + '/o', {method: 'POST'})", &["POST https://partner.example/o"]),
            ("axios.create({baseURL: '/api'}).post('//partner.example/o', {a: 1})", &["POST //partner.example/o"]),
            ("const P = ''; fetch('/app' + P + '/users', {method: 'POST'})", &["POST /app/users"]),
            // a renamed axios
            ("import http from 'axios'; const c = http.create({baseURL: 'https://partner.example'}); c.post('/o', {a: 1})", &["POST https://partner.example/o"]),
            ("const c = ft.create({baseURL: '/api/v1'}); c.post('/o', {a: 1})", &["POST /api/v1/o"]),
            // ordinary shapes of bundles
            ("var e = n(5); fetch(e.env.apiUrl + '/o', {method: 'POST'})", own),
            ("const e = require('./config'); fetch(e.apiUrl + '/o', {method: 'POST'})", own),
            ("const {apiUrl} = window.config; fetch(apiUrl + '/o', {method: 'POST'})", own),
            ("fetch(import.meta.env.VITE_API + '/o', {method: 'POST'})", own),
            ("const {origin} = window.location; fetch(origin + '/o', {method: 'POST'})", own),
        ]);
    }

    #[test]
    fn a_host_that_the_script_does_not_name_is_said_to_be_assumed() {
        let assumed = |script: &str| {
            let parsed = super::super::parse_script(script, Some("http://h.test"));
            assert_eq!(parsed.calls.len(), 1, "{script}");
            parsed.calls[0].call.host_assumed
        };
        let wrong: Vec<&str> = [
            ("fetch(env.api + '/o', {method: 'POST'})", true),
            ("fetch(host + '/o', {method: 'POST'})", true),
            ("function f(host) { fetch(`https://${host}/o`, {method: 'POST'}) }", true),
            ("const h = env.host; const API = h + '/api'; fetch(API + '/o', {method: 'POST'})", true),
            ("function f(cfg) { fetch((cfg.api || '') + '/o', {method: 'POST'}) }", true),
            ("function f(cfg) { fetch((cfg.api || '/api') + '/o', {method: 'POST'}) }", true),
            ("class A { base = inject(Config); go() { fetch(this.base + '/o', {method: 'POST'}) } }", true),
            ("axios.create({baseURL: env.api}).post('/o', {a: 1})", true),
            ("fetch(location.protocol + '//' + env.host + '/o', {method: 'POST'})", true),
            ("var e = n(5); fetch(e.env.apiUrl + '/o', {method: 'POST'})", true),
            ("fetch('/o', {method: 'POST'})", false),
            ("fetch(location.origin + '/o', {method: 'POST'})", false),
            ("const API = location.origin + '/api'; fetch(API + '/o', {method: 'POST'})", false),
            ("fetch(location.protocol + '//' + location.host + '/o', {method: 'POST'})", false),
            ("fetch((location.origin || '') + '/o', {method: 'POST'})", false),
            ("const P = ''; fetch(P + '/o', {method: 'POST'})", false),
            ("fetch('https://partner.example/o', {method: 'POST'})", false),
            ("fetch(env.proto + '//partner.example/o', {method: 'POST'})", false),
            ("function f(id) { fetch('/o/' + id, {method: 'POST'}) }", false),
            ("function f(id) { fetch('/' + id + '/o', {method: 'POST'}) }", false),
            ("function f(u) { axios.create({baseURL: '/api'}).post(u + '/o', {a: 1}) }", false),
        ]
        .into_iter()
        .filter(|(script, expected)| assumed(script) != *expected)
        .map(|(script, _)| script)
        .collect();
        assert_eq!(wrong, Vec::<&str>::new());
    }

    #[test]
    fn an_unknown_part_glued_to_a_path_is_dropped_only_when_it_is_a_query() {
        check(&[
            // review 1
            ("function f(id) { fetch(`/api/users/${id}`, {method: 'PUT'}) }", &["PUT /api/users/{param}"]),
            ("fetch('/api/' + p, {method: 'POST'})", &[]),
            // review 2
            ("function f(p) { fetch(`/api/${p}`, {method: 'POST'}) }", &[]),
            ("function f(url, d) { axios.create({baseURL: '/api'}).post(url, d) }", &[]),
            ("function f(url, l) { fetch('/api' + url + '?lang=' + l, {method: 'POST'}) }", &[]),
            ("function f(path) { fetch('/' + path, {method: 'POST'}) }", &[]),
            ("function f(opts) { fetch('/backend' + opts.url, {method: 'POST'}) }", &[]),
            ("function f(url) { fetch('/app/gateway' + url, {method: 'POST'}) }", &[]),
            // review 3
            ("function send(e, t) { axios.post('/app/gateway' + e, {v: t}) }", &[]),
            ("function f(url, l) { axios.post('/backend' + url + '?lang=' + l, {a: 1}) }", &[]),
            ("function f(e) { fetch('/app/gateway' + e) }", &[]),
            ("function f(url, query) { fetch('/backend' + url + query) }", &[]),
            ("function f(searchPath) { fetch('/backend' + searchPath) }", &[]),
            ("function f(id) { fetch(`/item-${id}/x`, {method: 'PUT'}) }", &[]),
            ("function f(id) { fetch(`/items/item-${id}`, {method: 'PUT'}) }", &[]),
            ("fetch('/orders' + (q ? '?' + q : ''))", &[]),
            // kept
            ("function f(query) { fetch('/orders' + query) }", &["GET /orders"]),
            ("function f(queryString) { fetch('/o/users' + queryString, {method: 'PUT'}) }", &["PUT /o/users"]),
            ("class A { host = '/o'; put(query, d) { this.http.put(this.host + '/users' + query, d) } }", &["PUT /o/users"]),
            ("function f(id) { fetch('/o/find?id=' + id) }", &["GET /o/find?id={param}"]),
            ("function f(path) { fetch('/o/sub/' + path, {method: 'DELETE'}) }", &["DELETE /o/sub/{param}"]),
        ]);
    }
}
