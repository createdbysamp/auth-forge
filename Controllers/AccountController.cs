using AspNetCoreGeneratedDocument;
using AuthForge.Models;
using AuthForge.Services;
using AuthForge.ViewModels;
using Microsoft.AspNetCore.Mvc;

namespace AuthForge.Controllers;

[Route("account/")]
public class AccountController : Controller
{
    // private class-wide variables
    private readonly ApplicationContext _context;
    private readonly IPasswordService _passwords;
    private const string SessionUserId = "userId";

    public AccountController(ApplicationContext context, IPasswordService passwords)
    {
        _context = context;
        _passwords = passwords;
    }

    // ===== Register ====== //
    [HttpGet("register")]
    public IActionResult RegisterForm()
    {
        return View(new RegisterFormViewModel());
    }

    // --- register POST --- //

    [HttpPost("register")]
    [ValidateAntiForgeryToken]
    public IActionResult ProcessRegisterForm(RegisterFormViewModel vm)
    {
        // processes form, performs validation, hashes the password, saves the new user to the db, and redirect to the home page after a successful registration

        // normalize validation to run on clean values
        vm.Email = (vm.Email ?? "").Trim().ToLowerInvariant();
        vm.Password = (vm.Password ?? "").Trim();
        vm.ConfirmPassword = (vm.ConfirmPassword ?? "").Trim();

        // is the model valid according to annotations?
        if (!ModelState.IsValid)
        {
            // validation failed - rerender to show field errors
            return View("RegisterForm", vm);
        }

        // is the email unique?
        bool emailAlreadyExists = _context.Users.Any((u) => u.Email == vm.Email);
        if (emailAlreadyExists)
        {
            // manually add a model error that will display in the view
            ModelState.AddModelError("Email", "Email already exists. Please LOG IN.");
            // re-render to show field error
            return View("RegisterForm", vm);
        }

        // hash the password with BCrypt before starting
        var hashedPassword = _passwords.Hash(vm.Password);

        // create and save the new user record
        var newUser = new User { Email = vm.Email, PasswordHash = hashedPassword };

        _context.Users.Add(newUser);
        _context.SaveChanges();

        // store the user's ID in session (acts as login)
        HttpContext.Session.SetInt32(SessionUserId, newUser.Id);

        // redirect to the home page (or dashboard)
        return RedirectToAction("Index", "Home");
    }

    // ===== Login ====== //
    [HttpGet("login")]
    public IActionResult LoginForm(string? error)
    {
        var loginFormViewModel = new LoginFormViewModel { Error = error };
        return View(loginFormViewModel);
    }

    [HttpPost("login")]
    [ValidateAntiForgeryToken]
    public IActionResult Login(LoginFormViewModel vm)
    {
        // normalize the email and password for validation
        vm.Email = (vm.Email ?? "").Trim().ToLowerInvariant();
        vm.Password = (vm.Password ?? "").Trim();

        // check if model is valid
        if (!ModelState.IsValid)
        {
            // re-render the view to show errors
            return View("LoginForm", vm);
        }
        // find the user in the database
        var maybeUser = _context.Users.SingleOrDefault(e => e.Email == vm.Email);
        if (maybeUser is null)
            return NotFound("if you're seeing this, you have a problem --------//");

        // check if the user exists and the password is correct

        if (maybeUser == null || !_passwords.Verify(vm.Password, maybeUser.PasswordHash))
        {
            return RedirectToAction("LoginForm", new { error = "Invalid email or password." });
        }
        // store the user's ID in session (acts as login)
        HttpContext.Session.SetInt32(SessionUserId, maybeUser.Id);

        // redirect to the home page (or dashboard)
        return RedirectToAction("Index", "Home");
    }

    // ===== LOGOUT ===== //

    [HttpPost("logout")]
    [ValidateAntiForgeryToken]
    public IActionResult Logout()
    {
        HttpContext.Session.Clear(); // clears all session data for current user
        return RedirectToAction("Index", "Home");
    }

    [HttpGet("logout")]
    public IActionResult LogoutGet()
    {
        HttpContext.Session.Clear(); // clears all session data for current user
        return RedirectToAction(
            "Index",
            "Home",
            new { message = "LogoutSuccess", redirect = true }
        );
    }

    // ==== Protected Route ==== //

    [HttpGet("protected")]
    public IActionResult Protected()
    {
        // check if a user's ID exists in the session
        if (HttpContext.Session.GetInt32(SessionUserId) is null)
        {
            // if not, redirect to the login form with a specific error message
            return RedirectToAction("LoginForm", new { error = "not-authenticated" });
        }
        // if they are logged in, get their ID and use it to get their email
        int userId = (int)HttpContext.Session.GetInt32(SessionUserId)!;
        var user = _context.Users.SingleOrDefault(u => u.Id == userId);

        // pass the user's email to the view
        ViewBag.UserEmail = user?.Email;

        return View(); // returns Views/Account/Protected.cshtml
    }
}
